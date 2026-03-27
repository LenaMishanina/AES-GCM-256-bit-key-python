from pydoc import plaintext

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


class AES_GCM:
    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("Key must be 32 bytes (256 bit)")
        self.key = key
        self.block_size = 16

    def xor_bytes(self, a, b):
        min_len = min(len(a), len(b))
        result = bytearray(min_len)
        print(result)
        for i in range(min_len):
            result[i] = a[i] ^ b[i]
        return bytes(result)

    # если блок недостаточного размера (не кратен 16 байт), то нужно добавить недостающие байты, чтобы длина стала кратной 16
    def pkcs7_pad(self, data):
        pad_len = self.block_size - (len(data) % self.block_size)
        if pad_len == 0:
            pad_len = self.block_size
        return data + bytes([pad_len] * pad_len)

    # удаляет паддинг (возвращает data в прежнее состояние, до pkcs7_pad)
    def pkcs7_unpad(self, data):
        if not data:
            return data

        pad_len = data[-1]

        if pad_len > self.block_size:
            raise ValueError("Invalid padding: pad length exceeds block size")

        for i in range(1, pad_len + 1):
            if data[-i] != pad_len:
                raise ValueError("Invalid padding: inconsistent pad bytes")

        return data[:-pad_len]

    def gf_multiply(self, x, y):
        """
        Умножение в поле Галуа GF(2^128)
        Используется полином: x^128 + x^7 + x^2 + x + 1
        """
        result = 0
        for i in range(127, -1, -1):
            if (y >> i) & 1:
                result ^= x

            # Редукция полиномом
            if (x >> 127) & 1:
                x = ((x << 1) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF) ^ 0xE1000000000000000000000000000000
            else:
                x = (x << 1) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
        return result

    # ШАГ 4: Реализация GHASH (ручная реализация)
    def ghash(self, h, aad, ciphertext):
        """
        GHASH - хеш в поле Галуа
        На входе: H (ключ GHASH), AAD, шифротекст
        На выходе: 16-байтный хеш
        """
        blocks = []

        # Шаг 1: Добавляем блоки AAD (дополняем нулями до 16 байт)
        for i in range(0, len(aad), self.block_size):
            block = aad[i:i + self.block_size]
            if len(block) < self.block_size:
                block += b'\x00' * (self.block_size - len(block))
            blocks.append(int.from_bytes(block, 'big'))

        # Шаг 2: Добавляем блоки шифротекста (дополняем нулями до 16 байт)
        for i in range(0, len(ciphertext), self.block_size):
            block = ciphertext[i:i + self.block_size]
            if len(block) < self.block_size:
                block += b'\x00' * (self.block_size - len(block))
            blocks.append(int.from_bytes(block, 'big'))

        # Шаг 3: Добавляем блок с длинами AAD и шифротекста в битах
        len_aad = len(aad) * 8
        len_ciphertext = len(ciphertext) * 8
        len_block = (len_aad << 64) | len_ciphertext
        blocks.append(len_block)

        # Шаг 4: Последовательное умножение в GF(2^128)
        # GHASH = (X1 * H^m) ⊕ (X2 * H^(m-1)) ⊕ ... ⊕ (Xm * H)
        x = 0
        for block in blocks:
            x = self.gf_multiply(x ^ block, h)

        return x.to_bytes(self.block_size, 'big')

my_key = get_random_bytes(32)
cipher = AES_GCM(my_key)
a = [1, 2]
b = [3, 2, 3]
c = cipher.xor_bytes(a,b)
print(c)

plain_text = get_random_bytes(2)
print("plain_text = ", plain_text)
padded_plain_text = cipher.pkcs7_pad(plain_text)
print("padded_plain_text = ", padded_plain_text)
unpadded_plain_text = cipher.pkcs7_unpad(padded_plain_text)
print("unpadded_plain_text = ", unpadded_plain_text)

d = "abcdef"
print(d[:-1])

