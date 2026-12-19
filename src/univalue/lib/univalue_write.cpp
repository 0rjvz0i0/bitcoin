// Copyright 2014 BitPay Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>
#include <univalue_escapes.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#ifdef __SSE2__
#include <emmintrin.h>
#endif

// Returns true if any of the 8 bytes in x needs escaping (a control character,
// '"', '\\' or 0x7f).
static inline bool has_escape(uint64_t x)
{
    constexpr uint64_t ones = 0x0101010101010101ULL;
    constexpr uint64_t highs = 0x8080808080808080ULL;
    const auto has_zero = [](uint64_t v) { return (v - ones) & ~v & highs; };
    const uint64_t control = (x - ones * 0x20) & ~x & highs;
    return (control | has_zero(x ^ (ones * '"')) | has_zero(x ^ (ones * '\\')) | has_zero(x ^ (ones * 0x7f))) != 0;
}

#ifdef __SSE2__
// Returns true if any of the 16 bytes at p needs escaping (same set as above).
static inline bool has_escape16(const char* p)
{
    const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    const __m128i control = _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(0x1f)), x);
    const __m128i quote = _mm_cmpeq_epi8(x, _mm_set1_epi8('"'));
    const __m128i backslash = _mm_cmpeq_epi8(x, _mm_set1_epi8('\\'));
    const __m128i del = _mm_cmpeq_epi8(x, _mm_set1_epi8(0x7f));
    const __m128i any = _mm_or_si128(_mm_or_si128(control, quote), _mm_or_si128(backslash, del));
    return _mm_movemask_epi8(any) != 0;
}
#endif

static inline uint64_t load64(const char* p)
{
    uint64_t x;
    std::memcpy(&x, p, sizeof(x));
    return x;
}

static inline uint32_t load32(const char* p)
{
    uint32_t x;
    std::memcpy(&x, p, sizeof(x));
    return x;
}

// Returns true if any of the n bytes at p needs escaping. The last block of a
// string overlaps the previous one instead of being scanned byte by byte.
static bool needs_escape(const char* p, size_t n)
{
    size_t i = 0;
#ifdef __SSE2__
    if (n >= 16) {
        for (; i + 16 < n; i += 16) {
            if (has_escape16(p + i)) return true;
        }
        return has_escape16(p + n - 16);
    }
#endif
    if (n >= 8) {
        for (; i + 8 < n; i += 8) {
            if (has_escape(load64(p + i))) return true;
        }
        return has_escape(load64(p + n - 8));
    }
    if (n >= 4) {
        return has_escape(load32(p) | uint64_t{load32(p + n - 4)} << 32);
    }
    for (; i < n; i++) {
        if (escapes[static_cast<unsigned char>(p[i])]) return true;
    }
    return false;
}

// Appends the quoted and escaped form of inS to outS.
static void append_json_string(const std::string& inS, std::string& outS)
{
    outS += '"';

    const size_t size = inS.size();
    const char* const data = inS.data();
    if (!needs_escape(data, size)) {
        outS.append(data, size);
        outS += '"';
        return;
    }
    size_t run_start = 0;
    size_t i = 0;
    while (i < size) {
#ifdef __SSE2__
        // Skip blocks of 16 bytes that need no escaping.
        if (size - i >= 16 && !has_escape16(data + i)) {
            i += 16;
            continue;
        }
#endif
        // Skip blocks of 8 bytes that need no escaping.
        if (size - i >= 8) {
            uint64_t block;
            std::memcpy(&block, data + i, sizeof(block));
            if (!has_escape(block)) {
                i += 8;
                continue;
            }
        }
        const size_t block_end = i + std::min<size_t>(8, size - i);
        for (; i < block_end; i++) {
            const char *escStr = escapes[static_cast<unsigned char>(data[i])];
            if (escStr) {
                outS.append(data + run_start, i - run_start);
                outS += escStr;
                run_start = i + 1;
            }
        }
    }
    outS.append(data + run_start, size - run_start);

    outS += '"';
}

std::string UniValue::write(unsigned int prettyIndent,
                            unsigned int indentLevel) const
{
    std::string s;
    s.reserve(1024);

    unsigned int modIndent = indentLevel;
    if (modIndent == 0)
        modIndent = 1;

    writeValue(prettyIndent, modIndent, s);

    return s;
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeValue(unsigned int prettyIndent, unsigned int indentLevel, std::string& s) const
{
    switch (typ) {
    case VNULL:
        s += "null";
        break;
    case VOBJ:
        writeObject(prettyIndent, indentLevel, s);
        break;
    case VARR:
        writeArray(prettyIndent, indentLevel, s);
        break;
    case VSTR:
        append_json_string(val, s);
        break;
    case VNUM:
        s += val;
        break;
    case VBOOL:
        s += (val == "1" ? "true" : "false");
        break;
    }
}

static void indentStr(unsigned int prettyIndent, unsigned int indentLevel, std::string& s)
{
    s.append(prettyIndent * indentLevel, ' ');
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeArray(unsigned int prettyIndent, unsigned int indentLevel, std::string& s) const
{
    s += '[';
    if (prettyIndent)
        s += '\n';

    for (unsigned int i = 0; i < values.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        values[i].writeValue(prettyIndent, indentLevel + 1, s);
        if (i != (values.size() - 1)) {
            s += ',';
        }
        if (prettyIndent)
            s += '\n';
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s += ']';
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeObject(unsigned int prettyIndent, unsigned int indentLevel, std::string& s) const
{
    s += '{';
    if (prettyIndent)
        s += '\n';

    for (unsigned int i = 0; i < keys.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        append_json_string(keys[i], s);
        s += ':';
        if (prettyIndent)
            s += ' ';
        values.at(i).writeValue(prettyIndent, indentLevel + 1, s);
        if (i != (values.size() - 1))
            s += ',';
        if (prettyIndent)
            s += '\n';
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s += '}';
}
