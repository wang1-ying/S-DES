from typing import List, Tuple

# same tables to ensure compatibility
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

def _bit_list_to_int(bits:List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | (b & 1)
    return v

def _int_to_bit_list(x:int, n:int) -> List[int]:
    return [ (x >> (n-1-i)) & 1 for i in range(n) ]

def _permute_int(x:int, in_bits:int, table:List[int]) -> int:
    # returns integer whose bit-length == len(table)
    bits = _int_to_bit_list(x, in_bits)
    out_bits = [bits[i-1] for i in table]
    return _bit_list_to_int(out_bits)

def generate_keys_from_int(key10:int) -> Tuple[int,int]:
    # key10: integer 0..1023
    p10 = _permute_int(key10, 10, P10)  # yields 10-bit int
    # split into high5, low5
    left = (p10 >> 5) & 0b11111
    right = p10 & 0b11111
    # left shift 1
    left1 = ((left << 1) & 0b11111) | ((left >> 4) & 1)
    right1 = ((right << 1) & 0b11111) | ((right >> 4) & 1)
    k1 = _permute_int((left1 << 5) | right1, 10, P8)  # k1 is 8-bit int
    # left shift 2 (from left1 state)
    left2 = ((left1 << 2) & 0b11111) | ((left1 >> 3) & 0b11)
    right2 = ((right1 << 2) & 0b11111) | ((right1 >> 3) & 0b11)
    k2 = _permute_int((left2 << 5) | right2, 10, P8)
    return k1, k2

def _sbox_lookup_int(n4:int, sbox) -> int:
    # n4 is 0..15
    b = [(n4 >> 3) & 1, (n4 >> 2) & 1, (n4 >> 1) & 1, n4 & 1]
    row = (b[0] << 1) | b[3]
    col = (b[1] << 1) | b[2]
    val = sbox[row][col]  # 0..3
    return val  # 2-bit value

def fk_int(block8:int, subkey8:int) -> int:
    # block8, subkey8 are ints 0..255
    L = (block8 >> 4) & 0xF
    R = block8 & 0xF
    # expand/permutate R (4 bits -> 8 bits)
    # build list then to int
    r_bits = [(R >> (3-i)) & 1 for i in range(4)]
    ep_bits = [ r_bits[i-1] for i in EP ]  # EP uses 1-based indexing
    ep_int = _bit_list_to_int(ep_bits)
    xor = ep_int ^ subkey8  # 8-bit
    left4 = (xor >> 4) & 0xF
    right4 = xor & 0xF
    s0v = _sbox_lookup_int(left4, S0)
    s1v = _sbox_lookup_int(right4, S1)
    # combine two 2-bit outputs into 4-bit value
    combined = ( (s0v << 2) | s1v ) & 0xF
    # p4 permutation
    combined_bits = [ (combined >> (3-i)) & 1 for i in range(4) ]
    p4_bits = [ combined_bits[i-1] for i in P4 ]
    p4_int = _bit_list_to_int(p4_bits)
    newL = L ^ p4_int
    return ((newL & 0xF) << 4) | (R & 0xF)

def encrypt_block_int(plain8_int:int, k1_int:int, k2_int:int) -> int:
    # initial permutation
    ip = _permute_int(plain8_int, 8, IP)
    after1 = fk_int(ip, k1_int)
    swapped = ((after1 & 0xF) << 4) | ((after1 >> 4) & 0xF)
    after2 = fk_int(swapped, k2_int)
    cipher = _permute_int(after2, 8, IP_INV)
    return cipher

def decrypt_block_int(cipher8_int:int, k1_int:int, k2_int:int) -> int:
    ip = _permute_int(cipher8_int, 8, IP)
    after1 = fk_int(ip, k2_int)
    swapped = ((after1 & 0xF) << 4) | ((after1 >> 4) & 0xF)
    after2 = fk_int(swapped, k1_int)
    plain = _permute_int(after2, 8, IP_INV)
    return plain

# adapters to match sdes_ref API (bit-lists)
def bits_from_str(s:str) -> List[int]:
    return [0 if ch=='0' else 1 for ch in s]

def bits_to_str(bits:List[int]) -> str:
    return ''.join('1' if b else '0' for b in bits)

def generate_keys(key10_bits:List[int]) -> Tuple[List[int], List[int]]:
    # convert bits -> int
    k_int = 0
    for b in key10_bits:
        k_int = (k_int << 1) | (b & 1)
    k1i, k2i = generate_keys_from_int(k_int)
    # convert ints to bit lists length 8
    k1 = [ (k1i >> (7-i)) & 1 for i in range(8) ]
    k2 = [ (k2i >> (7-i)) & 1 for i in range(8) ]
    return k1, k2

def encrypt_block(plain8_bits:List[int], k1_bits:List[int], k2_bits:List[int]) -> List[int]:
    # pack bits to int
    p = 0
    for b in plain8_bits: p = (p << 1) | (b & 1)
    k1i = 0
    for b in k1_bits: k1i = (k1i << 1) | (b & 1)
    k2i = 0
    for b in k2_bits: k2i = (k2i << 1) | (b & 1)
    c = encrypt_block_int(p, k1i, k2i)
    return [ (c >> (7-i)) & 1 for i in range(8) ]

def decrypt_block(cipher8_bits:List[int], k1_bits:List[int], k2_bits:List[int]) -> List[int]:
    c = 0
    for b in cipher8_bits: c = (c << 1) | (b & 1)
    k1i = 0
    for b in k1_bits: k1i = (k1i << 1) | (b & 1)
    k2i = 0
    for b in k2_bits: k2i = (k2i << 1) | (b & 1)
    p = decrypt_block_int(c, k1i, k2i)
    return [ (p >> (7-i)) & 1 for i in range(8) ]

if __name__ == "__main__":
    # small smoke check
    key = "1010000010"
    p = "11010111"
    k1,k2 = generate_keys(bits_from_str(key))
    c = encrypt_block(bits_from_str(p), k1, k2)
    r = decrypt_block(c, k1, k2)
    print("ALT K1:", bits_to_str(k1), "K2:", bits_to_str(k2))
    print("Plain:", p, "Cipher:", bits_to_str(c), "Recovered:", bits_to_str(r))