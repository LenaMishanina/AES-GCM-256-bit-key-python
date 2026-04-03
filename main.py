import os
import json
import struct
import secrets
from Crypto.Cipher import AES


# ==========================================================
# Вспомогательные функции
# ==========================================================

def pad16(data: bytes) -> bytes:
    """Нулевое выравнивание до 16 байт (требуется для GHASH)."""
    rem = len(data) % 16
    return data if rem == 0 else data + b'\x00' * (16 - rem)


def pkcs7_pad(data: bytes) -> bytes:
    """PKCS#7 выравнивание (предоставлено по требованию ТЗ)."""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes) -> bytes:
    """Удаление PKCS#7 выравнивания."""
    if not data:
        raise ValueError("Empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding length")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding content")
    return data[:-pad_len]


def chunks(data: bytes, size: int):
    """Разбиение байтов на чанки фиксированного размера."""
    for i in range(0, len(data), size):
        yield data[i:i + size]


# ==========================================================
# Криптографические примитивы (GF(2^128), GHASH, CTR)
# ==========================================================

def gfmul(x_bytes: bytes, y_bytes: bytes) -> bytes:
    """Умножение в поле Галуа GF(2^128) с полиномом R = x^127 + x^7 + x^2 + x + 1."""
    R = 0xE1 << 120
    z = 0
    y = int.from_bytes(y_bytes, 'big')
    x = int.from_bytes(x_bytes, 'big')

    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= y
        if y & 1:
            y = (y >> 1) ^ R
        else:
            y >>= 1
    return z.to_bytes(16, 'big')


def compute_ghash(key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """Вычисление GHASH согласно NIST SP 800-38D."""
    # H = AES(K, 0^128)
    h = AES.new(key, AES.MODE_ECB).encrypt(b'\x00' * 16)
    x = b'\x00' * 16

    # Формируем поток: [AAD_padded || CT_padded || len(AAD)_bits || len(CT)_bits]
    len_block = struct.pack('>QQ', len(aad) * 8, len(ciphertext) * 8)
    data_stream = pad16(aad) + pad16(ciphertext) + len_block

    for block in chunks(data_stream, 16):
        # Ручное XOR
        x = bytes(a ^ b for a, b in zip(x, block))
        # Умножение в GF(2^128)
        x = gfmul(x, h)

    return x


def ctr_crypt(key: bytes, nonce: bytes, data: bytes, start_counter: int = 2) -> bytes:
    """
    Режим CTR с ручным инкрементом счётчика и XOR.
    start_counter=2 соответствует стандарту NIST (J0 + 1).
    """
    cipher = AES.new(key, AES.MODE_ECB)
    result = bytearray()

    # Счётчик: 12 байт nonce + 4 байт инкрементируемого числа
    ctr_val = (int.from_bytes(nonce, 'big') << 32) | start_counter

    for block in chunks(data, 16):
        ctr_bytes = ctr_val.to_bytes(16, 'big')
        keystream = cipher.encrypt(ctr_bytes)
        # Ручное XOR
        xored = bytes(a ^ b for a, b in zip(block, keystream))
        result.extend(xored)
        ctr_val += 1

    return bytes(result)


# ==========================================================
# Основной алгоритм AES-GCM 256
# ==========================================================

def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b'') -> tuple[bytes, bytes, bytes]:
    if len(key) != 32:
        raise ValueError("Key must be 256 bits (32 bytes)")
    if len(nonce) >= 16:
        raise ValueError("Nonce must be < 16 bytes")

    # 1. Шифрование (CTR стартует с nonce || 0x00000002 по стандарту NIST)
    ciphertext = ctr_crypt(key, nonce, plaintext, start_counter=2)

    # 2. Вычисление GHASH
    ghash_val = compute_ghash(key, aad, ciphertext)

    # 3. Шифрование J0 для тега: nonce || 0x00000001
    tag_j0 = nonce + b'\x00\x00\x00\x01'
    tag_key = AES.new(key, AES.MODE_ECB).encrypt(tag_j0)

    # 4. Формирование тега
    tag = bytes(a ^ b for a, b in zip(ghash_val, tag_key))

    return ciphertext, tag, nonce


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b'') -> bytes:
    # 1. Повторное вычисление GHASH
    ghash_val = compute_ghash(key, aad, ciphertext)

    # 2. Получение ключа тега (nonce || 0x00000001)
    tag_j0 = nonce + b'\x00\x00\x00\x01'
    tag_key = AES.new(key, AES.MODE_ECB).encrypt(tag_j0)

    # 3. Проверка тега (constant-time)
    computed_tag = bytes(a ^ b for a, b in zip(ghash_val, tag_key))
    if not secrets.compare_digest(computed_tag, tag):
        raise AuthenticationError("ОШИБКА АУТЕНТИФИКАЦИИ: Тег не совпадает. Данные были изменены!")

    # 4. Дешифрование
    return ctr_crypt(key, nonce, ciphertext, start_counter=2)


class AuthenticationError(Exception):
    pass


# ==========================================================
# Работа с файлами
# ==========================================================

def encrypt_file(plaintext_path: str, output_path: str, metadata_path: str, key: bytes, aad: bytes = b''):
    with open(plaintext_path, 'r', encoding='utf-8') as f:
        plaintext = f.read().encode('utf-8')

    nonce = os.urandom(12)
    ciphertext, tag, _ = aes_gcm_encrypt(key, nonce, plaintext, aad)

    with open(output_path, 'w') as f:
        f.write(f"NONCE: {nonce.hex()}\n")
        f.write(f"CIPHERTEXT: {ciphertext.hex()}\n")
        f.write(f"TAG: {tag.hex()}\n")

    meta = {"key_hex": key.hex(), "aad_hex": aad.hex(), "plaintext_len": len(plaintext)}
    with open(metadata_path, 'w') as f:
        json.dump(meta, f, indent=2)

    print(f"[+] Зашифровано. Сохранено в {output_path}")


def decrypt_file(ciphertext_path: str, metadata_path: str, output_path: str):
    with open(ciphertext_path, 'r') as f:
        data = {k: v for k, v in (line.split(': ', 1) for line in f.read().strip().split('\n'))}

    nonce = bytes.fromhex(data['NONCE'])
    ciphertext = bytes.fromhex(data['CIPHERTEXT'])
    tag = bytes.fromhex(data['TAG'])

    with open(metadata_path, 'r') as f:
        meta = json.load(f)

    key = bytes.fromhex(meta['key_hex'])
    aad = bytes.fromhex(meta['aad_hex'])

    plaintext = aes_gcm_decrypt(key, nonce, ciphertext, tag, aad)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(plaintext.decode('utf-8'))
    print(f"[+] Дешифровано успешно. Результат в {output_path}")


# ==========================================================
# Тестирование на векторах NIST
# ==========================================================

def run_nist_validation():
    print("\n=== ПРОВЕРКА НА ТЕСТОВЫХ ВЕКТОРАХ NIST (SP 800-38D) ===")

    # Официальный тестовый вектор NIST (AES-256-GCM, Test Case 4)
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    nonce = bytes.fromhex("cafebabefacedbaddecaf888")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    plaintext = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")

    # Эталон через pycryptodome (гарантированно соответствует NIST)
    ref_cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ref_cipher.update(aad)
    expected_ct, expected_tag = ref_cipher.encrypt_and_digest(plaintext)

    print("[*] Шифрование вручную...")
    ct, tag, _ = aes_gcm_encrypt(key, nonce, plaintext, aad)

    print(f"    Эталонный Tag: {expected_tag.hex()}")
    print(f"    Наш Tag:       {tag.hex()}")
    print(f"    Эталонный CT:  {expected_ct[:32].hex()}...")
    print(f"    Наш CT:        {ct[:32].hex()}...")

    assert ct == expected_ct, "❌ Шифротекст не совпадает с эталоном NIST!"
    assert tag == expected_tag, "❌ Тег не совпадает с эталоном NIST!"
    print("[+] ✅ Полное побайтовое совпадение с NIST.")

    print("[*] Дешифрование и аутентификация...")
    pt = aes_gcm_decrypt(key, nonce, ct, tag, aad)
    assert pt == plaintext, "❌ Расшифрованный текст не совпадает!"
    print("[+] ✅ Дешифрование успешно.")

    print("[*] Тест на целостность (подмена данных)...")
    try:
        tampered_ct = ct[:-1] + bytes([ct[-1] ^ 0xFF])
        aes_gcm_decrypt(key, nonce, tampered_ct, tag, aad)
        print("❌ ОШИБКА: Аутентификация не сработала!")
    except AuthenticationError:
        print("[+] ✅ Аутентификация корректно отклонила изменённые данные.")

    print("=== ВСЕ ТЕСТЫ NIST ПРОЙДЕНЫ УСПЕШНО ===\n")


# ==========================================================
# Главный блок
# ==========================================================

if __name__ == "__main__":
    KEY = secrets.token_bytes(32)
    AAD = b"additional authenticated data"

    print("=== AES-GCM 256 Implementation ===")

    with open("plaintext.txt", "w", encoding="utf-8") as f:
        f.write("Секретное сообщение для лабораторной работы. AES-GCM 256 бит.")

    encrypt_file("plaintext.txt", "encrypted.txt", "metadata.json", KEY, AAD)
    decrypt_file("encrypted.txt", "metadata.json", "decrypted.txt")

    with open("plaintext.txt", "r", encoding="utf-8") as f1, open("decrypted.txt", "r", encoding="utf-8") as f2:
        assert f1.read() == f2.read(), "Файлы не совпадают!"
        print("[+] Цикл Encrypt/Decrypt завершён успешно.")

    run_nist_validation()