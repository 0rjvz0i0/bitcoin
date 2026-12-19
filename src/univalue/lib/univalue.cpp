// Copyright 2014 BitPay Inc.
// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>

#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

const UniValue NullUniValue;

void UniValue::clear()
{
    typ = VNULL;
    val.clear();
    keys.clear();
    values.clear();
}

void UniValue::setNull()
{
    clear();
}

void UniValue::setBool(bool val_)
{
    clear();
    typ = VBOOL;
    if (val_)
        val = "1";
}

static bool validNumStr(const std::string& s)
{
    std::string tokenVal;
    unsigned int consumed;
    enum jtokentype tt = getJsonToken(tokenVal, consumed, s.data(), s.data() + s.size());
    return (tt == JTOK_NUMBER);
}

void UniValue::setNumStr(std::string str)
{
    if (!validNumStr(str)) {
        throw std::runtime_error{"The string '" + str + "' is not a valid JSON number"};
    }

    clear();
    typ = VNUM;
    val = std::move(str);
}

void UniValue::assignInt(uint64_t val_)
{
    // Decimal digits are always a valid JSON number, no need to validate.
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), val_);
    typ = VNUM;
    val.assign(buf, res.ptr);
}

void UniValue::assignInt(int64_t val_)
{
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), val_);
    typ = VNUM;
    val.assign(buf, res.ptr);
}

void UniValue::setInt(uint64_t val_)
{
    clear();
    assignInt(val_);
}

void UniValue::setInt(int64_t val_)
{
    clear();
    assignInt(val_);
}

#ifdef __SIZEOF_INT128__
namespace {
__extension__ typedef unsigned __int128 uint128;

constexpr std::array<uint128, 33> MakePow5()
{
    std::array<uint128, 33> table{};
    table[0] = 1;
    for (size_t i = 1; i < table.size(); ++i) table[i] = table[i - 1] * 5;
    return table;
}
constexpr std::array<uint128, 33> POW5 = MakePow5();

constexpr std::array<char, 200> MakeDigitPairs()
{
    std::array<char, 200> table{};
    for (int i = 0; i < 100; ++i) {
        table[2 * i] = static_cast<char>('0' + i / 10);
        table[2 * i + 1] = static_cast<char>('0' + i % 10);
    }
    return table;
}
constexpr std::array<char, 200> DIGIT_PAIRS = MakeDigitPairs();

// Writes v < 10000 as four decimal digits.
inline void PutDigits4(char* out, uint32_t v)
{
    std::memcpy(out, &DIGIT_PAIRS[2 * (v / 100)], 2);
    std::memcpy(out + 2, &DIGIT_PAIRS[2 * (v % 100)], 2);
}

// Writes val like std::to_chars(..., std::chars_format::general, 16) does, using
// exact integer arithmetic, and returns the end of the output. Returns nullptr
// without writing a result for zero, subnormal and non-finite values and for
// magnitudes outside of roughly [1e-17, 1e16).
char* FormatFloat16(char* out, double val)
{
    constexpr uint128 TEN15 = 1000000000000000ULL;
    constexpr uint128 TEN16 = 10000000000000000ULL;

    uint64_t bits;
    std::memcpy(&bits, &val, sizeof(bits));
    const int biased = static_cast<int>((bits >> 52) & 0x7ff);
    if (biased == 0 || biased == 0x7ff) return nullptr;
    const uint64_t mant = (bits & ((uint64_t{1} << 52) - 1)) | (uint64_t{1} << 52);
    const int exp2 = biased - 1075; // |val| = mant * 2^exp2

    // Find exp10 such that n = |val| * 10^(15 - exp10) rounded to an integer has 16 digits.
    int exp10 = ((exp2 + 52) * 78913) >> 18; // floor(log10(|val|)), or one less
    uint128 n = 0;
    for (int attempt = 0;; ++attempt) {
        if (attempt == 3) return nullptr;
        const int scale = 15 - exp10;
        if (scale < 0 || scale > 32) return nullptr;
        // n = mant * 5^scale * 2^(exp2 + scale)
        const uint128 prod = uint128{mant} * POW5[scale];
        const int shift = -(exp2 + scale);
        uint128 rem = 0;
        uint128 half = 0;
        if (shift <= 0) {
            if (shift < -12) return nullptr;
            n = prod << -shift;
        } else if (shift < 128) {
            n = prod >> shift;
            rem = prod & ((uint128{1} << shift) - 1);
            half = uint128{1} << (shift - 1);
        } else {
            return nullptr;
        }
        if (n >= TEN16) {
            ++exp10;
            continue;
        }
        if (n < TEN15) {
            --exp10;
            continue;
        }
        // Round half to even.
        if (half != 0 && (rem > half || (rem == half && (n & 1)))) ++n;
        break;
    }
    if (n == TEN16) {
        n = TEN15;
        ++exp10;
    }
    if (exp10 > 15) return nullptr;

    // The 16 digits of n; the upper half is only there so that fixed-size
    // copies below stay inside the array.
    char digits[32] = {};
    const uint64_t rest = static_cast<uint64_t>(n);
    const uint32_t high = static_cast<uint32_t>(rest / 100000000);
    const uint32_t low = static_cast<uint32_t>(rest % 100000000);
    PutDigits4(digits, high / 10000);
    PutDigits4(digits + 4, high % 10000);
    PutDigits4(digits + 8, low / 10000);
    PutDigits4(digits + 12, low % 10000);
    int count = 16;
    while (count > 1 && digits[count - 1] == '0') --count;

    // Digits are copied 16 bytes at a time; the bytes past the end of the
    // output are overwritten later or ignored.
    char* p = out;
    if (bits >> 63) *p++ = '-';
    if (exp10 < -4) {
        *p++ = digits[0];
        if (count > 1) {
            *p++ = '.';
            std::memcpy(p, digits + 1, 16);
            p += count - 1;
        }
        *p++ = 'e';
        *p++ = '-';
        *p++ = static_cast<char>('0' + (-exp10) / 10);
        *p++ = static_cast<char>('0' + (-exp10) % 10);
    } else if (exp10 >= 0) {
        const int int_digits = exp10 + 1;
        if (count <= int_digits) {
            // Digits past count are zeros.
            std::memcpy(p, digits, 16);
            p += int_digits;
        } else {
            std::memcpy(p, digits, 16);
            std::memcpy(p + int_digits + 1, digits + int_digits, 16);
            p[int_digits] = '.';
            p += count + 1;
        }
    } else {
        const int zeros = -exp10 - 1;
        std::memcpy(p, "0.000", 5);
        std::memcpy(p + 2 + zeros, digits, 16);
        p += 2 + zeros + count;
    }
    return p;
}
} // namespace
#endif // __SIZEOF_INT128__

void UniValue::assignFloat(double val_)
{
    if (std::isfinite(val_)) {
        // Same as streaming with setprecision(16); finite output is always a valid JSON number.
        char buf[64];
#ifdef __SIZEOF_INT128__
        if (char* const fast_end = FormatFloat16(buf, val_)) {
            typ = VNUM;
            val.assign(buf, fast_end);
            return;
        }
#endif
        const auto res = std::to_chars(buf, buf + sizeof(buf), val_, std::chars_format::general, 16);
        typ = VNUM;
        val.assign(buf, res.ptr);
        return;
    }

    std::ostringstream oss;

    oss << std::setprecision(16) << val_;

    return setNumStr(oss.str());
}

void UniValue::setFloat(double val_)
{
    assignFloat(val_);
    keys.clear();
    values.clear();
}

void UniValue::setStr(std::string str)
{
    clear();
    typ = VSTR;
    val = std::move(str);
}

void UniValue::setArray()
{
    clear();
    typ = VARR;
}

void UniValue::setObject()
{
    clear();
    typ = VOBJ;
}

// Containers are usually filled with several elements: start with a small
// capacity instead of reallocating at sizes 1, 2, 4 and 8.
template <typename T>
static inline void reserveFirst(std::vector<T>& vec)
{
    // Sized so that the values of most containers fit without reallocating,
    // while a vector of values stays within the allocator's small-block cache.
    if (vec.capacity() == 0) vec.reserve(sizeof(T) > 64 ? 11 : 13);
}

void UniValue::push_back(UniValue val)
{
    checkType(VARR);

    reserveFirst(values);
    values.push_back(std::move(val));
}

void UniValue::push_backV(const std::vector<UniValue>& vec)
{
    checkType(VARR);

    values.insert(values.end(), vec.begin(), vec.end());
}

void UniValue::pushKVEnd(std::string key, UniValue val)
{
    checkType(VOBJ);

    reserveFirst(keys);
    reserveFirst(values);
    keys.push_back(std::move(key));
    values.push_back(std::move(val));
}

void UniValue::pushKV(std::string key, UniValue val)
{
    checkType(VOBJ);

    size_t idx;
    if (findKey(key, idx)) {
        values[idx] = std::move(val);
        return;
    }
    reserveFirst(keys);
    reserveFirst(values);
    keys.push_back(std::move(key));
    values.push_back(std::move(val));
}

void UniValue::pushKVs(UniValue obj)
{
    checkType(VOBJ);
    obj.checkType(VOBJ);

    for (size_t i = 0; i < obj.keys.size(); i++)
        pushKVEnd(std::move(obj.keys.at(i)), std::move(obj.values.at(i)));
}

void UniValue::getObjMap(std::map<std::string,UniValue>& kv) const
{
    if (typ != VOBJ)
        return;

    kv.clear();
    for (size_t i = 0; i < keys.size(); i++)
        kv[keys[i]] = values[i];
}

// Keys in an object frequently share a length or a prefix, so reject on the
// first and last characters before falling back to a full comparison.
static inline bool keyEquals(const std::string& candidate, std::string_view key)
{
    const size_t n = key.size();
    if (candidate.size() != n) return false;
    if (n == 0) return true;
    return candidate[0] == key[0] && candidate[n - 1] == key[n - 1] &&
           std::memcmp(candidate.data(), key.data(), n) == 0;
}

template <typename T>
static inline T loadWord(const char* p)
{
    T x;
    std::memcpy(&x, p, sizeof(x));
    return x;
}

// Returns the index of the first of the count keys that equals key, or count
// if there is none. Keys of 4 to 16 bytes are compared as two overlapping
// words, which together cover every byte.
static inline size_t findKeyIndex(const std::string* first, size_t count, std::string_view key)
{
    const size_t n = key.size();
    const char* const kd = key.data();
    if (n >= 8 && n <= 16) {
        const uint64_t head = loadWord<uint64_t>(kd);
        const uint64_t tail = loadWord<uint64_t>(kd + n - 8);
        for (size_t i = 0; i < count; i++) {
            const std::string& c = first[i];
            if (c.size() == n && loadWord<uint64_t>(c.data()) == head &&
                loadWord<uint64_t>(c.data() + n - 8) == tail) {
                return i;
            }
        }
    } else if (n >= 4 && n < 8) {
        const uint32_t head = loadWord<uint32_t>(kd);
        const uint32_t tail = loadWord<uint32_t>(kd + n - 4);
        for (size_t i = 0; i < count; i++) {
            const std::string& c = first[i];
            if (c.size() == n && loadWord<uint32_t>(c.data()) == head &&
                loadWord<uint32_t>(c.data() + n - 4) == tail) {
                return i;
            }
        }
    } else {
        for (size_t i = 0; i < count; i++) {
            if (keyEquals(first[i], key)) return i;
        }
    }
    return count;
}

bool UniValue::findKey(const std::string& key, size_t& retIdx) const
{
    const size_t i = findKeyIndex(keys.data(), keys.size(), key);
    if (i == keys.size()) return false;
    retIdx = i;
    return true;
}

bool UniValue::checkObject(const std::map<std::string,UniValue::VType>& t) const
{
    if (typ != VOBJ) {
        return false;
    }

    for (const auto& object: t) {
        size_t idx = 0;
        if (!findKey(object.first, idx)) {
            return false;
        }

        if (values.at(idx).getType() != object.second) {
            return false;
        }
    }

    return true;
}

const UniValue& UniValue::operator[](const std::string& key) const
{
    if (typ != VOBJ)
        return NullUniValue;

    size_t index = 0;
    if (!findKey(key, index))
        return NullUniValue;

    return values.at(index);
}

const UniValue& UniValue::operator[](size_t index) const
{
    if (typ != VOBJ && typ != VARR)
        return NullUniValue;
    if (index >= values.size())
        return NullUniValue;

    return values[index];
}

void UniValue::checkType(const VType& expected) const
{
    if (typ != expected) {
        throw type_error{"JSON value of type " + std::string{uvTypeName(typ)} + " is not of expected type " +
                                 std::string{uvTypeName(expected)}};
    }
}

const char *uvTypeName(UniValue::VType t)
{
    switch (t) {
    case UniValue::VNULL: return "null";
    case UniValue::VBOOL: return "bool";
    case UniValue::VOBJ: return "object";
    case UniValue::VARR: return "array";
    case UniValue::VSTR: return "string";
    case UniValue::VNUM: return "number";
    }

    // not reached
    return nullptr;
}

const UniValue& UniValue::find_value(std::string_view key) const
{
    const size_t i = findKeyIndex(keys.data(), keys.size(), key);
    if (i != keys.size()) return values[i];
    return NullUniValue;
}

void UniValue::reserve(size_t new_cap)
{
    values.reserve(new_cap);
    if (typ == VOBJ) {
        keys.reserve(new_cap);
    }
}
