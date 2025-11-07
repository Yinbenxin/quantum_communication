from channel import NetworkChannel
from qkd import Alice, Bob
from qiskit import QuantumCircuit
from multiprocessing import Pool
import argparse


def alice_proc(ip: str, alice_port: int, bob_port: int, key_len: int):
    n_bits = key_len * 3
    chan = NetworkChannel((ip, alice_port), (ip, bob_port), authkey=b"qkd")

    # Alice 准备量子比特（避免跨进程序列化复杂对象，发送编码规格）
    alice = Alice(n_bits)
    alice.prepare_qubits()
    encoded_specs = [(int(alice.bits[i]), int(alice.bases[i])) for i in range(n_bits)]

    # 发送编码规格和 Alice 的基（公开信道）
    chan.send(encoded_specs, "encoded_specs")
    chan.send(alice.bases, "alice_bases_public")

    # 接收 Bob 的基并生成筛选密钥
    bob_bases_public = chan.receive("bob_bases_public")
    alice.generate_sifted_key(bob_bases_public)
    print(f"Alice 的筛选密钥: {alice.sifted_key}")

    return alice.sifted_key


def bob_proc(ip: str, alice_port: int, bob_port: int, key_len: int):
    n_bits = key_len * 3
    chan = NetworkChannel((ip, bob_port), (ip, alice_port), authkey=b"qkd")

    # 接收编码规格并重建量子比特
    encoded_specs = chan.receive("encoded_specs")
    received_qubits = []
    for bit, basis in encoded_specs:
        qc = QuantumCircuit(1, 1)
        if bit == 1:
            qc.x(0)
        if basis == 1:
            qc.h(0)
        received_qubits.append(qc)

    # Bob 测量并公开自己的基
    bob = Bob(n_bits)
    bob.measure_qubits(received_qubits)
    chan.send(bob.bases, "bob_bases_public")

    # 接收 Alice 的基并生成筛选密钥
    alice_bases_public = chan.receive("alice_bases_public")
    bob.generate_sifted_key(alice_bases_public)
    print(f"Bob 的筛选密钥  : {bob.sifted_key}")

    return bob.sifted_key


def main():
    parser = argparse.ArgumentParser(description="在本机模拟两台机器（Alice/Bob）通过 IP 通信进行 QKD 并计算 QBER")
    parser.add_argument("--ip", default="192.168.77.161", help="本机 IP 地址（两端相同）")
    parser.add_argument("--alice-port", type=int, default=6000, help="Alice 监听端口")
    parser.add_argument("--bob-port", type=int, default=6001, help="Bob 监听端口")
    parser.add_argument("--key-len", type=int, default=128, help="目标密钥长度")
    args = parser.parse_args()

    print(f"启动本地并发进程，IP={args.ip}, Alice:{args.alice_port}, Bob:{args.bob_port}, key_len={args.key_len}")

    with Pool(processes=2) as pool:
        res_alice = pool.apply_async(alice_proc, (args.ip, args.alice_port, args.bob_port, args.key_len))
        res_bob = pool.apply_async(bob_proc, (args.ip, args.alice_port, args.bob_port, args.key_len))
        alice_key = res_alice.get()
        bob_key = res_bob.get()

    if not alice_key or not bob_key:
        print("未获得双方密钥，通信可能失败。")
        return

    # 计算 QBER
    min_len = min(len(alice_key), len(bob_key))
    mismatches = sum(1 for a, b in zip(alice_key[:min_len], bob_key[:min_len]) if a != b)
    qber = mismatches / min_len if min_len > 0 else float("inf")
    print(f"密钥错误率 (QBER): {qber:.2%}")


if __name__ == "__main__":
    main()