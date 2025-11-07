# -*- coding: utf-8 -*-

from re import T
import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import Aer
from numpy.random import randint, choice
import hashlib

# 获取一个全局后端
backend = Aer.get_backend('aer_simulator')

def get_message_hash(message):
    """计算并返回消息的 SHA256 哈希值。"""
    return hashlib.sha256(message.encode()).hexdigest()

class Signer:
    """
    代表量子签名协议中的签名方 Alice。
    """
    def __init__(self, n_qubits):
        self.n_qubits = n_qubits
        self.bits = None
        self.bases = None
        self.qubits = None

    def generate_quantum_key_repository(self):
        """生成并分发用于签名的量子比特仓库。"""
        self.bits = randint(2, size=self.n_qubits)
        self.bases = randint(2, size=self.n_qubits)
        
        self.qubits = []
        for i in range(self.n_qubits):
            qc = QuantumCircuit(1, 1)
            if self.bits[i] == 1:
                qc.x(0)
            if self.bases[i] == 1:
                qc.h(0)
            self.qubits.append(qc)
        
        print("--- 签名者 Alice 的操作 ---")
        print(f"Alice 生成了 {self.n_qubits} 个量子比特作为密钥仓库，并发送给 Bob。")
        return self.qubits

    def sign_message(self, message, k):
        """
        对给定消息的哈希值进行签名。
        
        Args:
            message (str): 需要签名的任意长度的经典消息。
            k (int): 用于本次签名的量子比特数量。
            
        Returns:
            dict: 包含了消息哈希值和签名信息的数字签名。
        """
        if k > self.n_qubits:
            raise ValueError("签名所需的比特数 k 不能超过仓库中的总数 n_qubits。")

        print("\n--- Alice 开始签名 ---")
        print(f"待签名的原始消息 M: '{message[:30]}...' (过长省略)")

        # 步骤 1: 对消息本身进行哈希，而不是直接使用消息
        msg_hash = get_message_hash(message)
        print(f"消息 M 的哈希值 h: {msg_hash}")
        
        # 使用哈希值作为随机种子，来选择签名的量子比特
        # 这确保了对同一哈希值（即同一消息）的签名是确定性的
        seed = int(msg_hash, 16) % (2**32)
        np.random.seed(seed)
        
        indices = choice(range(self.n_qubits), k, replace=False)
        indices.sort()

        k_bits = self.bits[indices]
        k_bases = self.bases[indices]
        
        # 签名现在包含的是消息的哈希值
        signature = {
            'hash': msg_hash,
            'indices': indices,
            'bits': k_bits,
            'bases': k_bases
        }
        
        print(f"Alice 使用 {k} 个量子比特对哈希值 h 进行了签名。")
        print("Alice 生成签名 S 并将其公布。\n")
        
        return signature

class Verifier:
    """
    代表量子签名协议中的验证方 Bob。
    """
    def __init__(self):
        self.stored_qubits = None
        self.n_qubits = 0

    def receive_and_store_qubits(self, qubits_from_alice):
        """接收并存储来自 Alice 的量子比特。"""
        self.stored_qubits = qubits_from_alice
        self.n_qubits = len(qubits_from_alice)
        print("\n--- 验证者 Bob 的操作 ---")
        print(f"Bob 收到了 {self.n_qubits} 个量子比特并安全地存储起来。\n")

    def verify_signature(self, message, signature):
        """
        验证收到的签名对于给定的消息是否有效。
        
        Args:
            message (str): 宣称的原始消息。
            signature (dict): 从 Alice 收到的签名。
        """
        print("--- Bob 开始验证 ---")
        print(f"Bob 收到待验证消息 M: '{message[:30]}...'")
        print(f"以及声称是对应此消息的签名 S。")

        # 步骤 1: Bob 独立计算收到的消息的哈希值
        expected_hash = get_message_hash(message)
        received_hash = signature['hash']
        print(f"Bob 独立计算的哈希 h': {expected_hash}")
        print(f"签名 S 中包含的哈希 h : {received_hash}")

        # 步骤 2: 对比哈希值。如果哈希值不匹配，说明消息或签名被篡改，无需进行量子验证。
        if expected_hash != received_hash:
            print("\n❌ 验证失败！消息哈希不匹配。消息可能已被篡改。")
            return False
        
        print("哈希值匹配，继续进行量子部分的验证...")
        
        # 步骤 3: 进行量子验证（此部分逻辑不变）
        indices = signature['indices']
        claimed_bits = signature['bits']
        claimed_bases = signature['bases']
        
        measured_bits = []
        mismatch_count = 0

        for i, idx in enumerate(indices):
            qc_to_measure = self.stored_qubits[idx].copy()
            qc_measure = QuantumCircuit(1, 1)
            if claimed_bases[i] == 1:
                qc_measure.h(0)
            qc_measure.measure(0, 0)
            
            full_circuit = qc_to_measure.compose(qc_measure)
            transpiled_circuit = transpile(full_circuit, backend)
            result = backend.run(transpiled_circuit, shots=1, memory=True).result()
            measured_bit = int(result.get_memory()[0])
            measured_bits.append(measured_bit)

            if measured_bit != claimed_bits[i]:
                mismatch_count += 1
        
        print(f"\nAlice 声称的比特: {claimed_bits}")
        print(f"Bob   测量的比特: {np.array(measured_bits)}")
        print(f"在 {len(indices)} 个比特中，发现 {mismatch_count} 个不匹配。")

        if mismatch_count == 0:
            print("\n✅ 验证成功！量子部分也匹配。该签名真实有效。")
            return True
        else:
            print("\n❌ 验证失败！量子部分不匹配。签名是伪造的。")
            return False

def prepare_qubits(n_qubits: int):
    """
    生成用于签名/验证的量子比特仓库（电路列表）及其对应的明文比特与基。

    返回 (qubits, bits, bases)。
    """
    signer = Signer(n_qubits)
    qubits = signer.generate_quantum_key_repository()
    return qubits, signer.bits, signer.bases

def quantum_sign(message: str, bits, bases, k_signature: int):
    """
    使用给定的明文比特与基，对消息的 SHA256 哈希进行量子签名。

    为保证确定性，签名选择的索引由消息哈希决定。

    返回签名字典：{"hash", "indices", "bits", "bases"}
    """
    if k_signature > len(bits):
        raise ValueError("签名所需的比特数 k 不能超过仓库中的总数")

    msg_hash = get_message_hash(message)
    seed = int(msg_hash, 16) % (2**32)
    np.random.seed(seed)
    indices = choice(range(len(bits)), k_signature, replace=False)
    indices.sort()

    k_bits = np.array(bits)[indices]
    k_bases = np.array(bases)[indices]

    signature = {
        "hash": msg_hash,
        "indices": indices,
        "bits": k_bits,
        "bases": k_bases,
    }
    return signature

def quantum_verify(message: str, signature: dict, stored_qubits):
    """
    使用存储的量子比特仓库验证签名。

    当消息哈希与签名中的哈希不一致，直接失败；否则对所述索引进行测量比对。

    返回 bool：是否验证成功。
    """
    expected_hash = get_message_hash(message)
    if expected_hash != signature.get("hash"):
        return False

    indices = signature["indices"]
    claimed_bits = signature["bits"]
    claimed_bases = signature["bases"]

    if max(indices) >= len(stored_qubits):
        raise ValueError("签名索引超出存储的量子比特范围")

    mismatch_count = 0
    for i, idx in enumerate(indices):
        qc_to_measure = stored_qubits[idx].copy()
        qc_measure = QuantumCircuit(1, 1)
        if claimed_bases[i] == 1:
            qc_measure.h(0)
        qc_measure.measure(0, 0)

        full_circuit = qc_to_measure.compose(qc_measure)
        transpiled_circuit = transpile(full_circuit, backend)
        result = backend.run(transpiled_circuit, shots=1, memory=True).result()
        measured_bit = int(result.get_memory()[0])
        if measured_bit != claimed_bits[i]:
            mismatch_count += 1

    return mismatch_count == 0

def run_simulation(n_qubits=400, k_signature=25):
    """
    主函数，运行整个模拟流程。
    n_qubits 被设置为符合要求的 400。
    """
    if n_qubits > 400:
        print(f"警告: 量子比特总数 {n_qubits} 超出要求 (≤400)。")
        return

    print("量子数字签名模拟（满足 n_qubits <= 400 的条件）")
    
    # 1. 初始化
    alice = Signer(n_qubits)
    bob = Verifier()
    alice1 = Signer(n_qubits)
    bob1 = Verifier()

    # 2. 分发阶段
    qubits_for_bob = alice.generate_quantum_key_repository()
    print(qubits_for_bob)
    bob.receive_and_store_qubits(qubits_for_bob)
    qubits_for_bob = alice1.generate_quantum_key_repository()
    bob1.receive_and_store_qubits(qubits_for_bob)
    # 3. 正常签名与验证
    # 消息可以任意长
    long_message = "这是 Alice 发送的一条非常长的消息，内容可以包含很多细节，比如合同条款、交易记录等等。" * 5
    signature = alice.sign_message(long_message, k=k_signature)
    bob1.stored_qubits = bob.stored_qubits

    # Bob 验证收到的长消息和签名
    bob1.verify_signature(long_message, signature)

    print("\n" + "-"*60 + "\n")



# --- 运行模拟 ---
if __name__ == '__main__':
    # 我们使用 400 个量子比特作为密钥仓库，满足 <= 400 的条件
    run_simulation(n_qubits=400, k_signature=128)