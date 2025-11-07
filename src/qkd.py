# -*- coding: utf-8 -*-

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import Aer
from numpy.random import randint

# 获取一个全局后端
backend = Aer.get_backend('aer_simulator')

class Alice:
    """
    代表 BB84 协议中的发送方 Alice。
    """
    def __init__(self, n_bits):
        self.n_bits = n_bits
        self.bits = None
        self.bases = None
        self.qubits = None
        self.sifted_key = None

    def prepare_qubits(self):
        """
        1. 生成随机比特和随机基。
        2. 根据比特和基制备量子比特。
        """
        self.bits = randint(2, size=self.n_bits)
        self.bases = randint(2, size=self.n_bits)
        
        self.qubits = []
        for i in range(self.n_bits):
            qc = QuantumCircuit(1, 1)
            # 如果比特是 1, 应用 X 门
            if self.bits[i] == 1:
                qc.x(0)
            # 如果基是 1 (Hadamard 基), 应用 H 门
            if self.bases[i] == 1:
                qc.h(0)
            self.qubits.append(qc)
        
        print("--- Alice 的操作 ---")
        print(f"Alice 的原始比特: {self.bits}")
        print(f"Alice 的编码基  : {self.bases} (0=Z, 1=X)")
        print("Alice 准备好量子比特，准备通过量子信道发送。\n")
        
    def generate_sifted_key(self, bob_bases):
        """
        对比自己和 Bob 的基，生成筛选后的密钥。
        """
        self.sifted_key = []
        for i in range(self.n_bits):
            if self.bases[i] == bob_bases[i]:
                self.sifted_key.append(self.bits[i])

class Bob:
    """
    代表 BB84 协议中的接收方 Bob。
    """
    def __init__(self, n_bits):
        self.n_bits = n_bits
        self.bases = None
        self.measured_bits = None
        self.sifted_key = None
        
    def measure_qubits(self, received_qubits):
        """
        1. 选择随机基。
        2. 测量从 Alice 收到的量子比特。
        """
        self.bases = randint(2, size=self.n_bits)
        self.measured_bits = []

        print("--- Bob 的操作 ---")
        print(f"Bob 的随机测量基: {self.bases} (0=Z, 1=X)")

        for i in range(self.n_bits):
            qc_bob = QuantumCircuit(1, 1)
            # 如果 Bob 选择 Hadamard 基, 应用 H 门
            if self.bases[i] == 1:
                qc_bob.h(0)
            qc_bob.measure(0, 0)
            
            # 将 Bob 的测量电路附加到收到的量子电路上
            full_circuit = received_qubits[i].compose(qc_bob)
            
            # 运行模拟
            transpiled_circuit = transpile(full_circuit, backend)
            result = backend.run(transpiled_circuit, shots=1, memory=True).result()
            measured_bit = int(result.get_memory()[0])
            self.measured_bits.append(measured_bit)
            
        print(f"Bob 测量得到的比特: {np.array(self.measured_bits)}\n")

    def generate_sifted_key(self, alice_bases):
        """
        对比自己和 Alice 的基，生成筛选后的密钥。
        """
        self.sifted_key = []
        for i in range(self.n_bits):
            if self.bases[i] == alice_bases[i]:
                self.sifted_key.append(self.measured_bits[i])


def eve_intercept_and_resend(qubits_from_alice):
    """
    模拟 Eve 在量子信道上的中间人攻击。
    """
    n_bits = len(qubits_from_alice)
    eve_bases = randint(2, size=n_bits)
    eve_measured_bits = []
    qubits_to_bob = []

    print("--- Eve 的窃听操作 ---")
    print(f"Eve 选择了随机基进行窃听: {eve_bases} (0=Z, 1=X)")

    for i in range(n_bits):
        # Eve 的测量电路
        qc_eve_measure = QuantumCircuit(1, 1)
        if eve_bases[i] == 1:
            qc_eve_measure.h(0)
        qc_eve_measure.measure(0, 0)
        
        # 组合 Alice 的电路和 Eve 的测量电路
        full_circuit = qubits_from_alice[i].compose(qc_eve_measure)
        
        # Eve 测量
        transpiled_circuit = transpile(full_circuit, backend)
        result = backend.run(transpiled_circuit, shots=1, memory=True).result()
        measured_bit = int(result.get_memory()[0])
        eve_measured_bits.append(measured_bit)

        # Eve 根据测量结果重新制备量子比特
        qc_resend = QuantumCircuit(1, 1)
        if measured_bit == 1:
            qc_resend.x(0)
        if eve_bases[i] == 1: # 使用她自己的基
            qc_resend.h(0)
        qubits_to_bob.append(qc_resend)

    print(f"Eve 测量得到的比特: {np.array(eve_measured_bits)}")
    print("Eve 重新准备了量子比特并发送给 Bob...\n")
    
    return qubits_to_bob, eve_measured_bits


def run_protocol(key_len=112, eavesdropper=False):
    """
    协调 Alice 和 Bob 之间的 BB84 协议流程。
    现在以目标密钥长度 key_len 作为输入参数。
    为确保筛选后密钥长度达到或超过目标，内部会发送更多量子比特。
    """
    n_bits = key_len * 3
    print(f"--- 开始 BB84 协议，目标密钥长度: {key_len} ---")
    print(f"窃听者 Eve 是否存在: {'是' if eavesdropper else '否'}")
    print(f"为保证长度，计划发送 {n_bits} 个量子比特。\n")

    # 1. 初始化 Alice 和 Bob
    alice = Alice(n_bits)
    bob = Bob(n_bits)

    # 2. Alice 制备量子比特
    alice.prepare_qubits()
    
    # 3. 量子信道传输
    print("--- 量子信道 ---")
    if eavesdropper:
        # Eve 截获、测量并重发
        qubits_for_bob, _ = eve_intercept_and_resend(alice.qubits)
    else:
        # 无窃听，直接传输
        print("量子比特直接从 Alice 发送给 Bob。\n")
        qubits_for_bob = alice.qubits
        
    # 4. Bob 测量量子比特
    bob.measure_qubits(qubits_for_bob)
    
    # 5. 经典信道通信：公开对比基
    print("--- 经典公共信道 ---")
    print("Alice 和 Bob 公开他们的基序列进行比对...\n")
    
    # 在这个模拟中，我们直接访问对方的 bases 属性来模拟公开广播
    alice_bases_public = alice.bases
    bob_bases_public = bob.bases
    
    alice.generate_sifted_key(bob_bases_public)
    bob.generate_sifted_key(alice_bases_public)
    
    matching_bases_indices = [i for i in range(n_bits) if alice_bases_public[i] == bob_bases_public[i]]
    
    print(f"Alice 的基: {alice_bases_public}")
    print(f"Bob 的基  : {bob_bases_public}")
    print(f"基匹配的位置索引: {matching_bases_indices}\n")
    
    print(f"Alice 的筛选密钥: {alice.sifted_key}")
    print(f"Bob 的筛选密钥  : {bob.sifted_key}\n")
    
    # --- 6. 结果分析与结论 ---
    print("--- 结论 ---")
    if not alice.sifted_key:
        print("没有匹配的基，无法生成密钥。")
        error_rate = float('inf')
    else:
        num_mismatches = np.sum(np.array(alice.sifted_key) != np.array(bob.sifted_key))
        key_length = len(alice.sifted_key)
        error_rate = num_mismatches / key_length

    print(f"密钥错误率 (QBER): {error_rate:.2%}")

    print(f"n_bits (QBER): {alice.n_bits}")

    if eavesdropper:
        if error_rate > 0:
            print(f"错误率大于 0！Alice 和 Bob 检测到了窃听行为，放弃此次密钥。")
        else:
            print("错误率为 0，Eve 本次窃听侥幸没有在密钥比对中暴露。")
    else:
        if error_rate == 0:
            sift_len = len(alice.sifted_key)
            if sift_len < key_len:
                print(f"筛选后可用密钥长度 {sift_len} 小于目标 {key_len}。")
                print("本次无法达到目标长度，请增大发送比特或重复运行。")
                final_key = ''.join(map(str, alice.sifted_key))
                print(f"当前共享密钥（长度 {sift_len}）: {final_key}")
            else:
                final_key = ''.join(map(str, alice.sifted_key[:key_len]))
                print("密钥完全匹配！成功生成共享密钥。")
                print(f"最终共享密钥（长度 {key_len}）: {final_key}")
        else:
            print("错误：在没有窃听的情况下，密钥仍不匹配。请检查模拟代码或环境。")

# --- 运行模拟 ---
if __name__ == '__main__':
    # 场景一: 没有窃听者 (默认目标密钥长度 112)
    run_protocol(key_len=128, eavesdropper=False)

    print("\n" + "="*60 + "\n")

    # # 场景二: 有窃听者 (目标密钥长度 112，通常会检测到并放弃)
    # run_protocol(key_len=112, eavesdropper=True)