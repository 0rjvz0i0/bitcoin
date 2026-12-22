// Copyright 2014 BitPay Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>
#include <univalue_escapes.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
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
static inline unsigned escape_mask(const __m128i x)
{
    const __m128i control = _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(0x1f)), x);
    const __m128i quote = _mm_cmpeq_epi8(x, _mm_set1_epi8('"'));
    const __m128i backslash = _mm_cmpeq_epi8(x, _mm_set1_epi8('\\'));
    const __m128i del = _mm_cmpeq_epi8(x, _mm_set1_epi8(0x7f));
    const __m128i any = _mm_or_si128(_mm_or_si128(control, quote), _mm_or_si128(backslash, del));
    return static_cast<unsigned>(_mm_movemask_epi8(any));
}

static inline bool has_escape_vec(const __m128i x)
{
    return escape_mask(x) != 0;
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
#ifdef __SSE2__
        if (n <= 32) {
            const __m128i head = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src));
            const __m128i tail = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + n - 16));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst), head);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + n - 16), tail);
            return;
        }
#endif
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

// Copies the n bytes at src to dst if none of them needs escaping and returns
// true. Otherwise returns false; the bytes at dst are then unspecified. Only
// the n bytes at dst are written. Strings of 16 bytes or more are checked and
// copied in the same pass; the last block overlaps the previous one.
static inline bool copy_if_plain(char* dst, const char* src, size_t n)
{
#ifdef __SSE2__
    if (n >= 16) {
        size_t i = 0;
        for (; i + 16 < n; i += 16) {
            const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
            if (has_escape_vec(x)) return false;
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), x);
        }
        const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + n - 16));
        if (has_escape_vec(x)) return false;
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + n - 16), x);
        return true;
    }
#endif
#ifdef __SSE2__
    if (n >= 8) {
        // Two overlapping words cover every byte.
        const uint64_t head = load64(src);
        const uint64_t tail = load64(src + n - 8);
        if (has_escape_vec(_mm_set_epi64x(static_cast<long long>(tail), static_cast<long long>(head)))) return false;
        std::memcpy(dst, &head, sizeof(head));
        std::memcpy(dst + n - 8, &tail, sizeof(tail));
        return true;
    }
#endif
    if (needs_escape(src, n)) return false;
    copy_bytes(dst, src, n);
    return true;
}

// Output buffer of write(): bytes are stored through a cursor into a buffer
// that starts on the stack and moves to the heap when it runs out of room.
// The buffer is never zero-filled; finish() copies the bytes written into the
// result string.
struct UniValueOutput {
    UniValueOutput() : cur(inline_buf), begin(inline_buf), end(inline_buf + sizeof(inline_buf)) {}
    UniValueOutput(const UniValueOutput&) = delete;
    UniValueOutput& operator=(const UniValueOutput&) = delete;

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
    void put2(char a, char b)
    {
        char* p = reserve(2);
        p[0] = a;
        p[1] = b;
        cur = p + 2;
    }
    // Writes an optional comma, a newline and n spaces.
    void newline_indent(bool comma, size_t n)
    {
        static constexpr size_t block = 32;
        char* p = reserve(n + block + 2);
        if (comma) *p++ = ',';
        *p++ = '\n';
        if (n <= block) {
            // Always store a whole block; the bytes past n are overwritten later.
#ifdef __SSE2__
            const __m128i spaces = _mm_set1_epi8(' ');
            for (size_t off = 0; off < block; off += 16)
                _mm_storeu_si128(reinterpret_cast<__m128i*>(p + off), spaces);
#else
            std::memset(p, ' ', block);
#endif
        } else {
            std::memset(p, ' ', n);
        }
        cur = p + n;
    }
    std::string finish() const
    {
        std::string result;
        result.reserve(cur - begin);
        for (const char* p = begin; p != cur;) {
            const size_t chunk = std::min<size_t>(copy_block, cur - p);
            result.append(p, chunk);
            p += chunk;
        }
        return result;
    }

    char* cur;

private:
    void grow(size_t n)
    {
        const size_t used = cur - begin;
        const size_t new_size = std::max<size_t>((end - begin) * 8, used + n);
        std::unique_ptr<char[]> bigger{new char[new_size]};
        for (size_t off = 0; off < used; off += copy_block)
            std::memcpy(bigger.get() + off, begin + off, std::min<size_t>(copy_block, used - off));
        heap = std::move(bigger);
        begin = heap.get();
        cur = begin + used;
        end = begin + new_size;
    }

    // Large copies are made in blocks of this size.
    static constexpr size_t copy_block = 1024;

    char* begin;
    char* end;
    std::unique_ptr<char[]> heap;
    char inline_buf[1024];
};

// Writes the escape sequence escStr, which is either two bytes (\n, \", ...)
// or six bytes (\u00XX), at p and returns the end of it.
static inline char* put_escaped(char* p, const char* escStr)
{
    const size_t len = escStr[1] == 'u' ? 6 : 2;
    std::memcpy(p, escStr, len);
    return p + len;
}

// Appends the quoted and escaped form of inS, which needs escaping, to out.
__attribute__((noinline)) static void append_json_string_escaped(const std::string& inS, UniValueOutput& out)
{
    const size_t size = inS.size();
    const char* const data = inS.data();
    if (size <= 128) {
        // A short string is escaped byte by byte into room for the worst case.
        // An escape is either two bytes (\n, \", ...) or six bytes (\u00XX).
        char* p = out.reserve(size * 6 + 2);
        *p++ = '"';
        size_t i = 0;
#ifdef __SSE2__
        // Blocks of 16 bytes are stored as they are up to the first byte that
        // needs escaping; the room for the worst case covers the whole block.
        while (size - i >= 16) {
            const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i));
            const unsigned mask = escape_mask(x);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(p), x);
            if (!mask) {
                p += 16;
                i += 16;
                continue;
            }
            const unsigned plain = __builtin_ctz(mask);
            p += plain;
            i += plain;
            p = put_escaped(p, escapes[static_cast<unsigned char>(data[i++])]);
        }
#endif
        for (; i < size; i++) {
            const char* const escStr = escapes[static_cast<unsigned char>(data[i])];
            if (!escStr) {
                *p++ = data[i];
            } else {
                p = put_escaped(p, escStr);
            }
        }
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

// Appends the quoted form of inS to out. Strings that need no escaping are
// copied in place.
static inline void append_json_string(const std::string& inS, UniValueOutput& out)
{
    const size_t size = inS.size();
    char* p = out.reserve(size + 2);
    if (copy_if_plain(p + 1, inS.data(), size)) {
        p[0] = '"';
        p[size + 1] = '"';
        out.cur = p + size + 2;
        return;
    }
    append_json_string_escaped(inS, out);
}

// Appends an optional comma, the quoted key that needs escaping, the colon and,
// for pretty output, a space.
__attribute__((noinline)) static void append_json_key_escaped(const std::string& key, UniValueOutput& out, bool comma, bool pretty)
{
    if (comma) out.put(',');
    append_json_string_escaped(key, out);
    if (pretty)
        out.put2(':', ' ');
    else
        out.put(':');
}

// Appends an optional comma, the quoted and escaped key, the colon and, for
// pretty output, a space.
static inline void append_json_key(const std::string& key, UniValueOutput& out, bool comma, bool pretty)
{
    const size_t size = key.size();
    char* p = out.reserve(size + 5);
    if (comma) *p++ = ',';
    *p++ = '"';
    if (copy_if_plain(p, key.data(), size)) {
        p += size;
        *p++ = '"';
        *p++ = ':';
        if (pretty) *p++ = ' ';
        out.cur = p;
        return;
    }
    append_json_key_escaped(key, out, comma, pretty);
}

std::string UniValue::write(unsigned int prettyIndent,
                            unsigned int indentLevel) const
{
    UniValueOutput out;

    unsigned int modIndent = indentLevel;
    if (modIndent == 0)
        modIndent = 1;

    writeValue(prettyIndent, modIndent, out);

    return out.finish();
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

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeArray(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const
{
    s.put('[');
    if (values.empty()) {
        if (prettyIndent)
            s.newline_indent(false, prettyIndent * (indentLevel - 1));
        s.put(']');
        return;
    }
    // The output goes through char pointers, so read the bounds only once.
    const UniValue* it = values.data();
    const UniValue* const last = it + values.size();
    // Numbers, strings and null are written without going through writeValue.
    const auto write_element = [&](const UniValue& v, unsigned int pretty) {
        if (v.typ == VNUM) {
            s.put(v.val.data(), v.val.size());
        } else if (v.typ == VSTR) {
            append_json_string(v.val, s);
        } else if (v.typ == VNULL) {
            s.put("null", 4);
        } else if (v.typ == VOBJ) {
            v.writeObject(pretty, indentLevel + 1, s);
        } else if (v.typ == VARR) {
            v.writeArray(pretty, indentLevel + 1, s);
        } else {
            v.writeValue(pretty, indentLevel + 1, s);
        }
    };
    if (prettyIndent) {
        const size_t inner = prettyIndent * indentLevel;
        const size_t outer = prettyIndent * (indentLevel - 1);
        s.newline_indent(false, inner);
        for (;;) {
            write_element(*it, prettyIndent);
            if (++it == last) break;
            s.newline_indent(true, inner);
        }
        s.newline_indent(false, outer);
    } else {
        for (;;) {
            write_element(*it, 0);
            if (++it == last) break;
            s.put(',');
        }
    }

    s.put(']');
}

// NOLINTNEXTLINE(misc-no-recursion)
void UniValue::writeObject(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const
{
    s.put('{');
    if (keys.empty()) {
        if (prettyIndent)
            s.newline_indent(false, prettyIndent * (indentLevel - 1));
        s.put('}');
        return;
    }
    // The output goes through char pointers, so read the bounds only once.
    const std::string* const key_data = keys.data();
    const UniValue* const value_data = values.data();
    const size_t count = keys.size();
    const size_t last = values.size() - 1;
    // Numbers, strings and null are written without going through writeValue.
    const auto write_member = [&](const UniValue& v, unsigned int pretty) {
        if (v.typ == VNUM) {
            s.put(v.val.data(), v.val.size());
        } else if (v.typ == VSTR) {
            append_json_string(v.val, s);
        } else if (v.typ == VNULL) {
            s.put("null", 4);
        } else if (v.typ == VOBJ) {
            v.writeObject(pretty, indentLevel + 1, s);
        } else if (v.typ == VARR) {
            v.writeArray(pretty, indentLevel + 1, s);
        } else {
            v.writeValue(pretty, indentLevel + 1, s);
        }
    };
    if (prettyIndent) {
        const size_t inner = prettyIndent * indentLevel;
        const size_t outer = prettyIndent * (indentLevel - 1);
        s.newline_indent(false, inner);
        for (size_t i = 0; i < count; i++) {
            append_json_key(key_data[i], s, false, true);
            write_member(value_data[i], prettyIndent);
            s.newline_indent(i != last, i != last ? inner : outer);
        }
    } else {
        // The comma separating a member from the previous one is written
        // together with the key.
        for (size_t i = 0; i < count; i++) {
            append_json_key(key_data[i], s, i != 0, false);
            write_member(value_data[i], 0);
        }
    }

    s.put('}');
}
