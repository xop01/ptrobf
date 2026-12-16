#include <windows.h>
#include <intrin.h>
#include <wmmintrin.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <type_traits>

using block = std::array<std::uint8_t, 16>;

struct alignas(16) key_schedule {
    __m128i keys[11];
};

extern "C" std::uint64_t read_thread_fs_base();
extern "C" int swap_thread_fs_base(std::uint64_t new_base, std::uint64_t out[3]);
extern "C" void encrypt_block(const block& input, const key_schedule& keys, block& output);
extern "C" void decrypt_block(const block& input, const key_schedule& keys, block& output);

// Holds ciphertext only; the caller supplies the schedule for each access.
template<typename value_type>
class protected_field {
    static_assert(std::is_trivially_copyable_v<value_type> && sizeof(value_type) <= sizeof(block));

public:
    void set(value_type value, const key_schedule& keys) {
        block plain{};
        std::memcpy(plain.data(), &value, sizeof(value));
        encrypt_block(plain, keys, bytes_);
    }

    value_type get(const key_schedule& keys) const {
        block plain{};
        decrypt_block(bytes_, keys, plain);
        value_type value{};
        std::memcpy(&value, plain.data(), sizeof(value));
        return value;
    }

    const block& stored() const {
        return bytes_;
    }

private:
    block bytes_{};
};

template<int round_constant>
static __m128i next_key(__m128i key) {
    const auto assist = _mm_aeskeygenassist_si128(key, round_constant);
    // Two prefix-XOR steps propagate each word to all higher words.
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 8));
    return _mm_xor_si128(key, _mm_shuffle_epi32(assist, 0xff));
}

static key_schedule public_test_schedule() {
    key_schedule schedule{};
    auto& k = schedule.keys;
    k[0] = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    k[1]  = next_key<0x01>(k[0]);
    k[2]  = next_key<0x02>(k[1]);
    k[3]  = next_key<0x04>(k[2]);
    k[4]  = next_key<0x08>(k[3]);
    k[5]  = next_key<0x10>(k[4]);
    k[6]  = next_key<0x20>(k[5]);
    k[7]  = next_key<0x40>(k[6]);
    k[8]  = next_key<0x80>(k[7]);
    k[9]  = next_key<0x1b>(k[8]);
    k[10] = next_key<0x36>(k[9]);
    return schedule;
}

static void print_hex(const block& bytes) {
    constexpr char digits[] = "0123456789abcdef";
    for (auto b : bytes) {
        std::cout << digits[b >> 4] << digits[b & 15];
    }
}

static void print_u64_hex(std::uint64_t value) {
    std::cout << "0x" << std::hex << std::right << std::setfill('0') << std::setw(16)
              << value << std::dec << std::setfill(' ');
}

// On x64 Windows the TEB is addressed through GS, not FS (NtCurrentTeb in
// winnt.h), so FS base can be redirected for a few instructions as long as it
// is restored before any call. wrfsbase is the FSGSBASE write; there is no
// "setfsbase" instruction (Linux exposes the same operation as ARCH_SET_FS).
static bool show_fs_base_redirect() {
    alignas(64) std::uint64_t block[8]{};
    block[0] = 0x1122334455667788ull;
    const auto target = reinterpret_cast<std::uint64_t>(block);
    const auto original = read_thread_fs_base();

    std::uint64_t out[3]{};
    unsigned long status = 0;
    __try {
        status = static_cast<unsigned long>(swap_thread_fs_base(target, out));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    const auto restored = read_thread_fs_base();

    std::cout << "\nFS base, this thread only\n"
                 "  original  ";
    print_u64_hex(original);
    std::cout << "\n  written   ";
    print_u64_hex(target);
    std::cout << "\n  readback  ";
    print_u64_hex(out[0]);
    std::cout << "\n  fs:[0]    ";
    print_u64_hex(out[1]);
    std::cout << "\n  restored  ";
    print_u64_hex(restored);
    std::cout << "\n  ";

    if (status != 0) {
        std::cout << "FAIL: exception 0x" << std::hex << status << std::dec << "\n";
        return false;
    }
    const bool changed = out[0] == target && out[1] == block[0];
    const bool ok = changed && restored == original;
    std::cout << (ok ? "PASS: FS base changed, read through fs:[0], restored.\n"
                     : "FAIL: FS base did not change or was not restored.\n");
    return ok;
}

static bool check_aes(const key_schedule& keys) {
    // FIPS 197 (2001), Appendix C.1, AES-128.
    constexpr block plain{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                          0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    constexpr block cipher{0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                           0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    block encrypted{}, decrypted{};
    encrypt_block(plain, keys, encrypted);
    decrypt_block(cipher, keys, decrypted);
    return encrypted == cipher && decrypted == plain;
}

template<typename value_type>
static bool show_round_trip(const key_schedule& keys, const char* name,
                            value_type original, value_type& recovered) {
    static_assert(std::is_trivially_copyable_v<value_type> && sizeof(value_type) <= sizeof(block));
    block plain{}, encrypted{}, decrypted{};
    std::memcpy(plain.data(), &original, sizeof(original));
    encrypt_block(plain, keys, encrypted);
    decrypt_block(encrypted, keys, decrypted);

    std::cout << std::left << std::setw(12) << name << std::setw(18) << original;
    print_hex(encrypted);
    if (decrypted != plain) {
        std::cout << "  FAIL: block mismatch\n";
        return false;
    }
    std::memcpy(&recovered, decrypted.data(), sizeof(recovered));
    std::cout << "  " << std::setw(18) << recovered << "PASS\n";
    return true;
}

template<typename value_type>
static bool show_field(const key_schedule& keys, const char* name,
                       protected_field<value_type>& field, value_type plain) {
    field.set(plain, keys);
    const auto recovered = field.get(keys);
    std::cout << std::left << std::setw(12) << name << std::setw(18) << plain;
    print_hex(field.stored());
    std::cout << "  " << std::setw(18) << recovered << (recovered == plain ? "PASS\n" : "FAIL\n");
    return recovered == plain;
}

static __declspec(noinline) int run_demo() {
    const auto keys = public_test_schedule();
    if (!check_aes(keys)) {
        std::cerr << "FAIL: AES-128 known-answer test.\n";
        return 1;
    }
    std::cout << "PASS: AES-NI encryption and decryption (FIPS 197 C.1).\n\n"
                 "value       original          AES-128 ciphertext                recovered         test\n";

    struct sample {
        std::uint32_t quantity;
        float weight;
    };
    sample item{42, 12.5f}, copy{};
    sample* restored = nullptr;
    if (!show_round_trip(keys, "pointer", &item, restored) || restored != &item) {
        return 1;
    }
    if (!show_round_trip(keys, "quantity", restored->quantity, copy.quantity) ||
        !show_round_trip(keys, "weight", restored->weight, copy.weight)) {
        return 1;
    }

    bool fs_checked = false;
    if (IsProcessorFeaturePresent(PF_RDWRFSGSBASE_AVAILABLE)) {
        const bool fs_nonzero = read_thread_fs_base() != 0;
        bool recovered = false;
        if (!show_round_trip(keys, "fs_nonzero", fs_nonzero, recovered)) {
            return 1;
        }
        if (!show_fs_base_redirect()) {
            return 1;
        }
        fs_checked = true;
    } else {
        std::cout << "\nSKIP: RDFSBASE unavailable.\n";
    }

    struct player_state {
        protected_field<std::uint32_t> health;
        protected_field<float> speed;
    };
    player_state player{};
    std::cout << "\nfield       plaintext         stored ciphertext                 recovered         test\n";
    if (!show_field(keys, "health", player.health, 100u) ||
        !show_field(keys, "speed", player.speed, 6.5f)) {
        return 1;
    }
    return fs_checked ? 0 : 2;
}

int main() {
    int cpu[4]{};
    __cpuid(cpu, 1);
    int result = 2;
    if (cpu[2] & (1 << 25)) {
        result = run_demo();
    } else {
        std::cout << "SKIP: AES-NI unavailable.\n";
    }

    DWORD mode{};
    if (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode)) {
        std::cout << "\nPress Enter to exit..." << std::flush;
        std::cin.get();
    }
    return result;
}
