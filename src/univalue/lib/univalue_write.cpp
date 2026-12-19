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
static inline bool has_escape_vec(const __m128i x)
{
    const __m128i control = _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(0x1f)), x);
    const __m128i quote = _mm_cmpeq_epi8(x, _mm_set1_epi8('"'));
    const __m128i backslash = _mm_cmpeq_epi8(x, _mm_set1_epi8('\\'));
    const __m128i del = _mm_cmpeq_epi8(x, _mm_set1_epi8(0x7f));
    const __m128i any = _mm_or_si128(_mm_or_si128(control, quote), _mm_or_si128(backslash, del));
    return _mm_movemask_epi8(any) != 0;
}

static inline bool has_escape16(const char* p)
{
    return has_escape_vec(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p)));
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

// Copies n bytes. Short copies use two overlapping loads and stores instead of
// a call to memcpy.
static inline void copy_bytes(char* dst, const char* src, size_t n)
{
    if (n > 16) {
        std::memcpy(dst, src, n);
    } else if (n >= 8) {
        const uint64_t head = load64(src);
        const uint64_t tail = load64(src + n - 8);
        std::memcpy(dst, &head, sizeof(head));
        std::memcpy(dst + n - 8, &tail, sizeof(tail));
    } else if (n >= 4) {
        const uint32_t head = load32(src);
        const uint32_t tail = load32(src + n - 4);
        std::memcpy(dst, &head, sizeof(head));
        std::memcpy(dst + n - 4, &tail, sizeof(tail));
    } else if (n > 0) {
        const char first = src[0];
        const char middle = src[n >> 1];
        const char last = src[n - 1];
        dst[0] = first;
        dst[n >> 1] = middle;
        dst[n - 1] = last;
    }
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
    if (n >= 8) {
        return has_escape_vec(_mm_set_epi64x(static_cast<long long>(load64(p + n - 8)), static_cast<long long>(load64(p))));
    }
    if (n >= 4) {
        return has_escape_vec(_mm_set1_epi64x(static_cast<long long>(load32(p) | uint64_t{load32(p + n - 4)} << 32)));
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

// Output buffer of write(): the result string is kept resized to the room
// available, bytes are stored through a cursor, and finish() trims it to the
// bytes written.
struct UniValueOutput {
    explicit UniValueOutput(std::string& s) : str(s)
    {
        str.resize(1024);
        cur = str.data();
        end = cur + str.size();
    }

    // Makes room for n more bytes and returns the write position.
    char* reserve(size_t n)
    {
        if (static_cast<size_t>(end - cur) < n) grow(n);
        return cur;
    }
    void put(char c)
    {
        *reserve(1) = c;
        ++cur;
    }
    void put(const char* data, size_t n)
    {
        copy_bytes(reserve(n), data, n);
        cur += n;
    }
    void put(const char* data) { put(data, std::strlen(data)); }
    void fill(size_t n, char c)
    {
        std::memset(reserve(n), c, n);
        cur += n;
    }
    void finish() { str.resize(cur - str.data()); }

    char* cur;

private:
    void grow(size_t n)
    {
        const size_t used = cur - str.data();
        str.resize(std::max(str.size() * 2, used + n));
        cur = str.data() + used;
        end = str.data() + str.size();
    }

    std::string& str;
    char* end;
};

// Appends the quoted and escaped form of inS to out.
static void append_json_string(const std::string& inS, UniValueOutput& out)
{
    const size_t size = inS.size();
    const char* const data = inS.data();
    if (!needs_escape(data, size)) {
        char* p = out.reserve(size + 2);
        *p++ = '"';
        copy_bytes(p, data, size);
        p += size;
        *p++ = '"';
        out.cur = p;
        return;
    }
    out.put('"');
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
                out.put(data + run_start, i - run_start);
                out.put(escStr);
                run_start = i + 1;
            }
        }
    }
    out.put(data + run_start, size - run_start);

    out.put('"');
}

std::string UniValue::write(unsigned int prettyIndent,
                            unsigned int indentLevel) const
{
    std::string s;
    UniValueOutput out(s);

    unsigned int modIndent = indentLevel;
    if (modIndent == 0)
        modIndent = 1;

    writeValue(prettyIndent, modIndent, out);

    out.finish();
    return s;
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeValue(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const
{
    switch (typ) {
    case VNULL:
        s.put("null", 4);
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
        s.put(val.data(), val.size());
        break;
    case VBOOL:
        if (val.size() == 1 && val[0] == '1')
            s.put("true", 4);
        else
            s.put("false", 5);
        break;
    }
}

static void indentStr(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s)
{
    s.fill(prettyIndent * indentLevel, ' ');
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeArray(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const
{
    s.put('[');
    if (prettyIndent)
        s.put('\n');

    for (unsigned int i = 0; i < values.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        values[i].writeValue(prettyIndent, indentLevel + 1, s);
        const bool more = i != (values.size() - 1);
        if (prettyIndent) {
            if (more)
                s.put(",\n", 2);
            else
                s.put('\n');
        } else if (more) {
            s.put(',');
        }
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s.put(']');
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeObject(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const
{
    s.put('{');
    if (prettyIndent)
        s.put('\n');

    for (unsigned int i = 0; i < keys.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        append_json_string(keys[i], s);
        if (prettyIndent)
            s.put(": ", 2);
        else
            s.put(':');
        values[i].writeValue(prettyIndent, indentLevel + 1, s);
        const bool more = i != (values.size() - 1);
        if (prettyIndent) {
            if (more)
                s.put(",\n", 2);
            else
                s.put('\n');
        } else if (more) {
            s.put(',');
        }
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s.put('}');
}
