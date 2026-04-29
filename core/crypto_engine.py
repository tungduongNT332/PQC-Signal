import hashlib
from pqcrypto.sign import ml_dsa_65

class CryptoEngine:
    @staticmethod
    def generate_keypair():
        """
        Tạo cặp khóa hậu lượng tử theo chuẩn ML-DSA-65.
        Trả về: khóa công khai và khóa bí mật dưới dạng bytes.
        """
        public_key, private_key = ml_dsa_65.generate_keypair()
        return public_key, private_key

    @staticmethod
    def sign_data(private_key: bytes, data: bytes) -> bytes:
        """
        Ký dữ liệu (tệp) bằng khóa bí mật.
        """
        return ml_dsa_65.sign(private_key, data)

    @staticmethod
    def verify_data(public_key: bytes, data: bytes, signature: bytes) -> bool:
        """
        Xác thực chữ ký số bằng khóa công khai.
        Trả về False nếu chữ ký không đúng định dạng hoặc không hợp lệ.
        """
        try:
            return ml_dsa_65.verify(public_key, data, signature)
        except Exception:
            # pqcrypto có thể phát sinh ngoại lệ khi chữ ký sai định dạng/độ dài
            return False

    @staticmethod
    def key_fingerprint(key_data: bytes, length: int = 16) -> str:
        """
        Tạo fingerprint ngắn cho khóa để người dùng dễ nhận diện.
        """
        digest = hashlib.sha256(key_data).hexdigest().upper()
        return digest[:length]
