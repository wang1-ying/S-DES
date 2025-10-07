from typing import List, Tuple

P10 = [3,5,2,7,4,10,1,9,8,6]
P8  = [6,3,7,4,8,5,10,9]
IP  = [2,6,3,1,4,8,5,7]
IP_INV = [4,1,3,5,7,2,8,6]
EP  = [4,1,2,3,2,3,4,1]
P4  = [2,4,3,1]

S0 = [
    [1,0,3,2],
    [3,2,1,0],
    [0,2,1,3],
    [3,1,3,2],
]
S1 = [
    [0,1,2,3],
    [2,0,1,3],
    [3,0,1,0],
    [2,1,0,3],
]

def _bits_from_int(v:int, n:int) -> List[int]:
    return [(v >> (n-1-i)) & 1 for i in range(n)]

def _int_from_bits(bits:List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | (b & 1)
    return v

def permute(bits:List[int], table:List[int]) -> List[int]:
    return [bits[i-1] for i in table]

def left_shift(bits:List[int], n:int) -> List[int]:
    n %= len(bits)
    return bits[n:] + bits[:n]

def sbox_lookup(bits4:List[int], sbox) -> List[int]:
    row = (bits4[0] << 1) | bits4[3]
    col = (bits4[1] << 1) | bits4[2]
    val = sbox[row][col]
    return [(val >> 1) & 1, val & 1]

def generate_keys(key10_bits:List[int]) -> Tuple[List[int], List[int]]:
    if len(key10_bits) != 10:
        raise ValueError("Key must be 10 bits")
    p10 = permute(key10_bits, P10)
    left, right = p10[:5], p10[5:]
    left1, right1 = left_shift(left,1), left_shift(right,1)
    k1 = permute(left1 + right1, P8)
    left2, right2 = left_shift(left1,2), left_shift(right1,2)
    k2 = permute(left2 + right2, P8)
    return k1, k2

def fk(bits8:List[int], subkey:List[int]) -> List[int]:
    L, R = bits8[:4], bits8[4:]
    ep = permute(R, EP)
    xor1 = [a ^ b for a,b in zip(ep, subkey)]
    left4, right4 = xor1[:4], xor1[4:]
    s0 = sbox_lookup(left4, S0)
    s1 = sbox_lookup(right4, S1)
    p4 = permute(s0 + s1, P4)
    newL = [a ^ b for a,b in zip(L, p4)]
    return newL + R

def encrypt_block(plain8_bits:List[int], k1:List[int], k2:List[int]) -> List[int]:
    ip = permute(plain8_bits, IP)
    after1 = fk(ip, k1)
    swapped = after1[4:] + after1[:4]
    after2 = fk(swapped, k2)
    cipher = permute(after2, IP_INV)
    return cipher

def decrypt_block(cipher8_bits:List[int], k1:List[int], k2:List[int]) -> List[int]:
    ip = permute(cipher8_bits, IP)
    after1 = fk(ip, k2)
    swapped = after1[4:] + after1[:4]
    after2 = fk(swapped, k1)
    plain = permute(after2, IP_INV)
    return plain

# helpers to work with string forms
def bits_from_str(s:str) -> List[int]:
    if len(s) != len(s.strip()) or any(ch not in '01' for ch in s):
        raise ValueError("bits_from_str expects a string of 0/1")
    return [0 if ch=='0' else 1 for ch in s]

def bits_to_str(bits:List[int]) -> str:
    return ''.join('1' if b else '0' for b in bits)

# small testable entrypoints
if __name__ == "__main__":
    # quick internal smoke test
    key = "1010000010"
    p = "11010111"
    k1,k2 = generate_keys(bits_from_str(key))
    c = encrypt_block(bits_from_str(p), k1, k2)
    r = decrypt_block(c, k1, k2)
    print("K1:", bits_to_str(k1), "K2:", bits_to_str(k2))
    print("Plain:", p, "Cipher:", bits_to_str(c), "Recovered:", bits_to_str(r))