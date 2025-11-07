"""
简单的 HMAC 实现封装，基于 Python 标准库 `hmac` 与 `hashlib`。

提供两个主要函数：
- `hmac_digest(key, message, algorithm='sha256', output='hex')`：计算消息的 HMAC 摘要
- `verify_hmac(key, message, mac, algorithm='sha256', mac_format='hex')`：常量时间比较验证

支持常见算法：`sha256`（默认）、`sha512`、`sha1`、`md5` 等，只要系统的 `hashlib` 可用即可。
key 和 message 可为 `str`（按 UTF-8 编码）或 `bytes`。
"""

from __future__ import annotations

import hmac
import hashlib
from typing import Union


def _to_bytes(data: Union[str, bytes]) -> bytes:
    """将输入统一转换为 bytes（str 按 UTF-8 编码）。"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError("key/message 必须为 str 或 bytes 类型")


def _resolve_digestmod(algorithm: str):
    """将算法名称解析为 hmac 可用的 digestmod。

    优先使用字符串名称（hmac 支持字符串），并在不可用时回退到具体构造函数。
    """
    alg = algorithm.lower()

    # 如果 hashlib 声称支持该算法名，直接返回字符串即可
    if alg in {a.lower() for a in hashlib.algorithms_available}:
        return alg

    # 常见算法的显式映射回退
    mapping = {
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
        "sha1": hashlib.sha1,
        "md5": hashlib.md5,
    }
    if alg in mapping:
        return mapping[alg]

    raise ValueError(f"不支持的算法: {algorithm}")


def hmac_digest(
    key: Union[str, bytes],
    message: Union[str, bytes],
    algorithm: str = "sha256",
    output: str = "hex",
) -> Union[str, bytes]:
    """
    计算消息的 HMAC 摘要。

    Args:
        key: 密钥，str 或 bytes。
        message: 待认证的消息，str 或 bytes。
        algorithm: 摘要算法，默认 'sha256'。
        output: 输出格式，'hex'（默认）或 'bytes'。

    Returns:
        str 或 bytes：根据 output 返回 hex 字符串或原始字节。
    """
    key_b = _to_bytes(key)
    msg_b = _to_bytes(message)
    digestmod = _resolve_digestmod(algorithm)

    mac = hmac.new(key_b, msg_b, digestmod)
    if output == "hex":
        return mac.hexdigest()
    elif output == "bytes":
        return mac.digest()
    else:
        raise ValueError("output 仅支持 'hex' 或 'bytes'")


def verify_hmac(
    key: Union[str, bytes],
    message: Union[str, bytes],
    mac: Union[str, bytes],
    algorithm: str = "sha256",
    mac_format: str = "hex",
) -> bool:
    """
    常量时间验证消息与给定 MAC 是否匹配。

    Args:
        key: 密钥，str 或 bytes。
        message: 原始消息，str 或 bytes。
        mac: 传入的 MAC 值；当 mac_format='hex' 时应为十六进制字符串，否则为 bytes。
        algorithm: 摘要算法，默认 'sha256'。
        mac_format: 传入 MAC 的格式：'hex' 或 'bytes'。

    Returns:
        bool：是否匹配。
    """
    expected = hmac_digest(key, message, algorithm=algorithm, output="bytes")

    if mac_format == "hex":
        try:
            provided = bytes.fromhex(mac if isinstance(mac, str) else mac.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"无效的十六进制 MAC 字符串: {e}")
    elif mac_format == "bytes":
        provided = mac if isinstance(mac, bytes) else _to_bytes(mac)
    else:
        raise ValueError("mac_format 仅支持 'hex' 或 'bytes'")

    return hmac.compare_digest(expected, provided)


# 便捷封装
def hmac_sha256(key: Union[str, bytes], message: Union[str, bytes], output: str = "hex"):
    return hmac_digest(key, message, algorithm="sha256", output=output)


def hmac_sha512(key: Union[str, bytes], message: Union[str, bytes], output: str = "hex"):
    return hmac_digest(key, message, algorithm="sha512", output=output)


__all__ = [
    "hmac_digest",
    "verify_hmac",
    "hmac_sha256",
    "hmac_sha512",
]
#key 用qkd生成的密钥
res=hmac_sha256("key", "message")
print(res)
print(verify_hmac("key", "message", res))