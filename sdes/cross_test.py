import random
import time
from sdes_ref import generate_keys as gen_ref_keys, encrypt_block as enc_ref, decrypt_block as dec_ref, bits_from_str, bits_to_str
from sdes_alt import generate_keys as gen_alt_keys, encrypt_block as enc_alt, decrypt_block as dec_alt

LOGFILE = "cross_test_log.txt"
SUMMARY = "summary_report.txt"

# --- color print utils ---
class Color:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    END = "\033[0m"

def cprint(color, text):
    print(f"{color}{text}{Color.END}")

def rand_key10():
    return format(random.getrandbits(10), '010b')

def rand_plain8():
    return format(random.getrandbits(8), '08b')

def test_case(key_str, plain_str):
    k_bits = bits_from_str(key_str)
    p_bits = bits_from_str(plain_str)

    k1_ref, k2_ref = gen_ref_keys(k_bits)
    k1_alt, k2_alt = gen_alt_keys(k_bits)

    c_ref = enc_ref(p_bits, k1_ref, k2_ref)
    c_alt = enc_alt(p_bits, k1_alt, k2_alt)

    c_ref_s = bits_to_str(c_ref)
    c_alt_s = bits_to_str(c_alt)

    p_from_cref_by_alt = dec_alt(c_ref, k1_alt, k2_alt)
    p_from_calt_by_ref = dec_ref(c_alt, k1_ref, k2_ref)

    return {
        'key': key_str,
        'plain': plain_str,
        'c_ref': c_ref_s,
        'c_alt': c_alt_s,
        'dec_cross_alt': bits_to_str(p_from_cref_by_alt),
        'dec_cross_ref': bits_to_str(p_from_calt_by_ref),
        'pass': c_ref_s == c_alt_s and bits_to_str(p_from_cref_by_alt) == plain_str and bits_to_str(p_from_calt_by_ref) == plain_str
    }

def run_cross_test(ncases=20, seed=2025):
    random.seed(seed)
    start = time.time()
    results = [test_case(rand_key10(), rand_plain8()) for _ in range(ncases)]
    duration = time.time() - start

    passed = [r for r in results if r['pass']]
    failed = [r for r in results if not r['pass']]

    # write detailed log
    with open(LOGFILE, 'w', encoding='utf-8') as f:
        f.write(f"Cross-test detailed log\nRun time: {time.ctime()}\n")
        f.write(f"Cases: {ncases}, Duration: {duration:.4f}s\n\n")
        for i, r in enumerate(results):
            f.write(f"Case {i+1}: {'PASS' if r['pass'] else 'FAIL'}\n")
            f.write(f"  Key = {r['key']} | Plain = {r['plain']}\n")
            f.write(f"  Cipher_ref = {r['c_ref']}\n")
            f.write(f"  Cipher_alt = {r['c_alt']}\n")
            f.write(f"  Decrypt_alt(C_ref) = {r['dec_cross_alt']}\n")
            f.write(f"  Decrypt_ref(C_alt) = {r['dec_cross_ref']}\n\n")

    # write summary report
    with open(SUMMARY, 'w', encoding='utf-8') as s:
        s.write("S-DES Cross Test Summary Report\n")
        s.write("="*40 + "\n")
        s.write(f"Total Cases: {ncases}\n")
        s.write(f"Passed Cases: {len(passed)}\n")
        s.write(f"Failed Cases: {len(failed)}\n")
        s.write(f"Duration: {duration:.4f} seconds\n")
        s.write(f"Success Rate: {len(passed)/ncases*100:.2f}%\n")
        s.write("="*40 + "\n\n")
        if failed:
            s.write("Failed Details:\n")
            for i, r in enumerate(failed):
                s.write(f"Case {i+1}: Key={r['key']} Plain={r['plain']} | C_ref={r['c_ref']} C_alt={r['c_alt']}\n")

    # --- print summary to console ---
    print("\n" + "="*60)
    print(Color.BOLD + Color.CYAN + "🌟  S-DES Cross Implementation Test Summary" + Color.END)
    print("="*60)
    print(f"Total Cases: {Color.BOLD}{ncases}{Color.END}")
    print(f"Passed: {Color.GREEN}{len(passed)}{Color.END}")
    print(f"Failed: {Color.RED}{len(failed)}{Color.END}")
    print(f"Duration: {duration:.4f} s")
    print(f"Success Rate: {Color.GREEN if not failed else Color.YELLOW}{len(passed)/ncases*100:.2f}%{Color.END}")
    print(f"Log saved to: {Color.CYAN}{LOGFILE}{Color.END}")
    print(f"Summary report: {Color.CYAN}{SUMMARY}{Color.END}")
    print("="*60)

    if not failed:
        cprint(Color.GREEN, " ALL TESTS PASSED! Both implementations are equivalent.\n")
    else:
        cprint(Color.RED, " Some tests failed! Check log for mismatch details.\n")

if __name__ == "__main__":
    run_cross_test(ncases=20, seed=2025)