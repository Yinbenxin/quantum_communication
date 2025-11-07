from time import sleep
from multiprocessing import Manager
from multiprocessing.connection import Listener, Client
import threading


class Channel:
    def __init__(self, self_ip, peer_ip, store=None):
        self.self_ip = self_ip
        self.peer_ip = peer_ip
        self.timeout = 100
        # 使用共享字典以支持跨进程通信
        if store is None:
            self.qubits = Manager().dict()
        else:
            self.qubits = store

    def send(self, qubits, key):
        self.qubits[key] = qubits
        
    def receive(self, key):
        for i in range(self.timeout):
            if key in self.qubits:
                break
            sleep(1)
            print(f"{i}_st {self.self_ip} 等待 {self.peer_ip} 发送量子比特...")
        received_qubits = self.qubits[key]
        del self.qubits[key]
        return received_qubits


class NetworkChannel:
    """
    使用标准库 `multiprocessing.connection` 实现的跨主机 TCP 通信信道。

    - 在本机启动后台监听线程，持续接收来自对端的消息并存入本地字典。
    - 发送时连接对端地址，推送 (key, payload)。
    - 接收时在本地缓存中阻塞等待指定 key 出现。

    两端必须约定相同的 authkey，且互相知道对方的 IP 与端口。
    """

    def __init__(self, self_addr, peer_addr, authkey: bytes = b"qkd", timeout: int = 100):
        """
        Args:
            self_addr: 本机监听地址，如 ("0.0.0.0", 6000) 或 ("192.168.1.10", 6000)
            peer_addr: 对端地址，如 ("192.168.1.11", 6001)
            authkey: 双方约定的鉴权密钥（bytes）
            timeout: receive 最大等待的秒数（轮询次数）
        """
        self.self_addr = self._parse_addr(self_addr)
        self.peer_addr = self._parse_addr(peer_addr)
        self.authkey = authkey
        self.timeout = timeout
        self._store = {}

        # 启动后台监听线程，持续接收消息
        self._serve_thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._serve_thread.start()
    @staticmethod
    def _parse_addr(spec):
        """
        接受 (host, port) 元组或 "host:port" 字符串，返回标准 (host, int(port))。
        """
        if isinstance(spec, tuple) and len(spec) == 2:
            host, port = spec
            return (host, int(port))
        if isinstance(spec, str):
            host, port_str = spec.rsplit(":", 1)
            return (host, int(port_str))
        raise ValueError(f"不支持的地址格式: {spec}")
        
    def _serve_loop(self):
        listener = Listener(self.self_addr, authkey=self.authkey)
        while True:
            try:
                conn = listener.accept()
                try:
                    msg = conn.recv()  # 期望收到 (key, payload)
                    if isinstance(msg, tuple) and len(msg) == 2:
                        key, payload = msg
                        self._store[key] = payload
                except Exception:
                    pass
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
            except Exception:
                # 监听异常时继续循环，避免线程退出
                continue

    def send(self, payload, key: str):
        """发送消息到对端，payload 可为任意可 pickled 的对象（包含 Qiskit 量子电路）。

        为避免对端监听尚未就绪导致的连接拒绝，加入重试与等待。
        """
        last_err = None
        for i in range(self.timeout):
            try:
                conn = Client(self.peer_addr, authkey=self.authkey)
                try:
                    conn.send((key, payload))
                finally:
                    conn.close()
                return
            except Exception as e:
                last_err = e
                sleep(1)
                print(f"{i}_st {self.self_addr} 等待 {self.peer_addr} 监听以发送 '{key}'...")
        # 超时仍未成功，抛出最后的错误
        raise last_err if last_err else ConnectionError("发送失败：未知错误")

    def receive(self, key: str):
        """
        阻塞式接收指定 key 的消息；在本地缓存中轮询，最多等待 timeout 秒。
        """
        for i in range(self.timeout):
            if key in self._store:
                break
            sleep(1)
            print(f"{i}_st {self.self_addr} 等待 {self.peer_addr} 发送 '{key}'...")
        payload = self._store.get(key)
        if key in self._store:
            del self._store[key]
        return payload
