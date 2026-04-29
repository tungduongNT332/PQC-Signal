import base64
import hashlib
import json
import os
from datetime import datetime, timezone

class FileHandler:
    SIGNATURE_FORMAT = "PQC-FILESIGNER-SIG-V1"
    SIGNATURE_ALGORITHM = "ML-DSA-65"

    @staticmethod
    def read_binary(file_path: str) -> bytes:
        """Đọc tệp dưới dạng dữ liệu nhị phân thô."""
        with open(file_path, 'rb') as f:
            return f.read()

    @staticmethod
    def write_binary(file_path: str, data: bytes):
        """Ghi dữ liệu nhị phân, tự động tạo thư mục nếu chưa tồn tại."""
        os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
        with open(file_path, 'wb') as f:
            f.write(data)

    @staticmethod
    def save_key(file_path: str, key_data: bytes):
        FileHandler.write_binary(file_path, key_data)

    @staticmethod
    def load_key(file_path: str) -> bytes:
        return FileHandler.read_binary(file_path)

    @staticmethod
    def sha256_hex(data: bytes) -> str:
        """Tính SHA-256 dưới dạng chuỗi hexa."""
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def build_signature_bundle(signature: bytes, source_data: bytes, signer_fingerprint: str) -> bytes:
        """
        Đóng gói chữ ký theo định dạng JSON để lưu kèm metadata.
        """
        bundle = {
            "format": FileHandler.SIGNATURE_FORMAT,
            "algorithm": FileHandler.SIGNATURE_ALGORITHM,
            "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "file_sha256": FileHandler.sha256_hex(source_data),
            "signer_fingerprint": signer_fingerprint,
            "signature_b64": base64.b64encode(signature).decode("ascii"),
        }
        return json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")

    @staticmethod
    def extract_signature_and_metadata(signature_blob: bytes) -> tuple[bytes, dict]:
        """
        Tách chữ ký thực tế và metadata từ tệp .pqc_sig.
        Hỗ trợ cả định dạng cũ (chỉ bytes chữ ký).
        """
        try:
            text_data = signature_blob.decode("utf-8")
            payload = json.loads(text_data)
            if payload.get("format") != FileHandler.SIGNATURE_FORMAT:
                raise ValueError("Sai định dạng chữ ký")
            signature = base64.b64decode(payload["signature_b64"], validate=True)
            metadata = {
                "format": payload.get("format"),
                "algorithm": payload.get("algorithm"),
                "created_at_utc": payload.get("created_at_utc"),
                "file_sha256": payload.get("file_sha256"),
                "signer_fingerprint": payload.get("signer_fingerprint", "Không rõ"),
                "legacy": False,
            }
            return signature, metadata
        except Exception:
            return signature_blob, {
                "format": "LEGACY-RAW-SIGNATURE",
                "algorithm": FileHandler.SIGNATURE_ALGORITHM,
                "created_at_utc": "Không rõ",
                "file_sha256": None,
                "signer_fingerprint": "Không rõ",
                "legacy": True,
            }

    @staticmethod
    def save_signature(original_file_path: str, signature: bytes, source_data: bytes, signer_fingerprint: str) -> str:
        """Lưu tệp chữ ký với phần mở rộng .pqc_sig (kèm metadata)."""
        sig_path = f"{original_file_path}.pqc_sig"
        signature_bundle = FileHandler.build_signature_bundle(signature, source_data, signer_fingerprint)
        FileHandler.write_binary(sig_path, signature_bundle)
        return sig_path

    @staticmethod
    def load_signature(file_path: str) -> bytes:
        return FileHandler.read_binary(file_path)
