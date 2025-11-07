import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import Aer
from numpy.random import choice
import hashlib

backend = Aer.get_backend("aer_simulator")


def _hash(message: str) -> str:
    return hashlib.sha256(message.encode()).hexdigest()


def prepare_qubits(n_qubits: int):
    signer_bits = np.random.randint(2, size=n_qubits)
    signer_bases = np.random.randint(2, size=n_qubits)

    qubits = []
    for i in range(n_qubits):
        qc = QuantumCircuit(1, 1)
        if signer_bits[i] == 1:
            qc.x(0)
        if signer_bases[i] == 1:
            qc.h(0)
        qubits.append(qc)
    return qubits, signer_bits, signer_bases


def quantum_sign(message: str, bits, bases, k_signature: int):
    if k_signature > len(bits):
        raise ValueError("k_signature 不能超过量子仓库大小")
    msg_hash = _hash(message)
    seed = int(msg_hash, 16) % (2**32)
    np.random.seed(seed)
    indices = choice(range(len(bits)), k_signature, replace=False)
    indices.sort()
    k_bits = np.array(bits)[indices]
    k_bases = np.array(bases)[indices]
    return {
        "hash": msg_hash,
        "indices": indices,
        "bits": k_bits,
        "bases": k_bases,
    }


def quantum_verify(message: str, signature: dict, stored_qubits) -> bool:
    expected_hash = _hash(message)
    if expected_hash != signature.get("hash"):
        return False

    indices = signature["indices"]
    claimed_bits = signature["bits"]
    claimed_bases = signature["bases"]
    if max(indices) >= len(stored_qubits):
        raise ValueError("签名索引超出存储量子比特范围")

    mismatch = 0
    for i, idx in enumerate(indices):
        qc_to_measure = stored_qubits[idx].copy()
        qc_measure = QuantumCircuit(1, 1)
        if int(claimed_bases[i]) == 1:
            qc_measure.h(0)
        qc_measure.measure(0, 0)

        full_circuit = qc_to_measure.compose(qc_measure)
        transpiled_circuit = transpile(full_circuit, backend)
        result = backend.run(transpiled_circuit, shots=1, memory=True).result()
        measured_bit = int(result.get_memory()[0])
        if measured_bit != int(claimed_bits[i]):
            mismatch += 1
    return mismatch == 0


__all__ = [
    "prepare_qubits",
    "quantum_sign",
    "quantum_verify",
]

def main():
    import sys
    args = sys.argv[1:]
    message = args[0] if args else "Hello Quantum Signature"
    n_qubits = int(args[1]) if len(args) > 1 else 400
    k_signature = int(args[2]) if len(args) > 2 else min(128, n_qubits)

    qubits, bits, bases = prepare_qubits(n_qubits)
    signature = quantum_sign(message, bits, bases, k_signature)
    valid = quantum_verify(message, signature, qubits)

    print({
        "message": message[:64] + ("..." if len(message) > 64 else ""),
        "n_qubits": n_qubits,
        "k_signature": k_signature,
        "hash": signature.get("hash"),
        "indices_count": len(signature.get("indices", [])),
        "valid": bool(valid),
    })

if __name__ == "__main__":
    main()