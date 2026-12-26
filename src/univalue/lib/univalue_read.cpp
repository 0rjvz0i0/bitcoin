// Copyright 2014 BitPay Inc.
// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>
#include <univalue_utffilter.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef __SSE2__
#include <emmintrin.h>
#endif

/*
 * According to stackexchange, the original json test suite wanted
 * to limit depth to 22.  Widely-deployed PHP bails at depth 512,
 * so we will follow PHP's lead, which should be more than sufficient
 * (further stackexchange comments indicate depth > 32 rarely occurs).
 */
static constexpr size_t MAX_JSON_DEPTH = 512;

static bool json_isdigit(int ch)
{
    return ((ch >= '0') && (ch <= '9'));
}

// convert hexadecimal string to unsigned integer
static const char *hatoui(const char *first, const char *last,
                          unsigned int& out)
{
    unsigned int result = 0;
    for (; first != last; ++first)
    {
        int digit;
        if (json_isdigit(*first))
            digit = *first - '0';

        else if (*first >= 'a' && *first <= 'f')
            digit = *first - 'a' + 10;

        else if (*first >= 'A' && *first <= 'F')
            digit = *first - 'A' + 10;

        else
            break;

        result = 16 * result + digit;
    }
    out = result;

    return first;
}

// Returns true if all 8 bytes in x are plain printable ASCII: no control
// characters, no bytes >= 0x80, no '"' and no '\\'.
static inline bool is_plain_block(uint64_t x)
{
    constexpr uint64_t ones = 0x0101010101010101ULL;
    constexpr uint64_t highs = 0x8080808080808080ULL;
    const auto has_zero = [](uint64_t v) { return (v - ones) & ~v & highs; };
    const uint64_t control = (x - ones * 0x20) & ~x & highs;
    return ((x & highs) | control | has_zero(x ^ (ones * '"')) | has_zero(x ^ (ones * '\\'))) == 0;
}

// Returns a pointer to the first byte in [raw, end) that is not plain
// printable ASCII (see above), or end if there is none.
static inline const char* skipPlain(const char* raw, const char* end)
{
#ifdef __SSE2__
    // 16 bytes at a time; the movemask locates the first byte that is not plain.
    while (end - raw >= 16) {
        const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(raw));
        // As signed bytes, control characters and bytes >= 0x80 are all below 0x20.
        const __m128i control = _mm_cmplt_epi8(x, _mm_set1_epi8(0x20));
        const __m128i quote = _mm_cmpeq_epi8(x, _mm_set1_epi8('"'));
        const __m128i backslash = _mm_cmpeq_epi8(x, _mm_set1_epi8('\\'));
        const __m128i special = _mm_or_si128(_mm_or_si128(control, quote), backslash);
        const unsigned mask = static_cast<unsigned>(_mm_movemask_epi8(special));
        if (mask) return raw + __builtin_ctz(mask);
        raw += 16;
    }
#endif
    while (end - raw >= 8) {
        uint64_t block;
        std::memcpy(&block, raw, sizeof(block));
        if (!is_plain_block(block)) break;
        raw += 8;
    }
    while (raw < end && (unsigned char)*raw >= 0x20 &&
           (unsigned char)*raw < 0x80 && *raw != '"' && *raw != '\\')
        raw++;
    return raw;
}

// Returns a pointer to the first byte in [p, end) that is not a decimal digit,
// or end if there is none.
static inline const char* skipDigits(const char* p, const char* end)
{
#ifdef __SSE2__
    // 16 bytes at a time. Subtracting '0' - 0x80 maps the digits to the 10
    // smallest signed byte values, so one signed comparison selects them.
    while (end - p >= 16) {
        const __m128i x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        const __m128i shifted = _mm_sub_epi8(x, _mm_set1_epi8('0' - 0x80));
        const __m128i nondigits = _mm_cmpgt_epi8(shifted, _mm_set1_epi8(-0x80 + 9));
        const unsigned nondigit = static_cast<unsigned>(_mm_movemask_epi8(nondigits));
        if (nondigit) return p + __builtin_ctz(nondigit);
        p += 16;
    }
#endif
    while (p < end && json_isdigit(*p))
        p++;
    return p;
}

// Scans the number that starts at raw and, on success, advances raw past it.
static enum jtokentype scanNumber(const char*& raw, const char* end)
{
    // part 1: int
    const char *first = raw;

    const char *firstDigit = first;
    if (!json_isdigit(*firstDigit))
        firstDigit++;
    if ((*firstDigit == '0') && json_isdigit(firstDigit[1]))
        return JTOK_ERR;

    raw++;                                    // skip first char

    if ((*first == '-') && (raw < end) && (!json_isdigit(*raw)))
        return JTOK_ERR;

    // Many numbers have a single digit before the point: look at the next byte
    // before scanning a block.
    if (raw < end && json_isdigit(*raw))      // skip digits
        raw = skipDigits(raw + 1, end);

    // part 2: frac
    if (raw < end && *raw == '.') {
        raw++;                                // skip .

        if (raw >= end || !json_isdigit(*raw))
            return JTOK_ERR;
        raw = skipDigits(raw + 1, end);       // skip digits
    }

    // part 3: exp
    if (raw < end && (*raw == 'e' || *raw == 'E')) {
        raw++;                                // skip E

        if (raw < end && (*raw == '-' || *raw == '+')) // skip +/-
            raw++;

        if (raw >= end || !json_isdigit(*raw))
            return JTOK_ERR;
        while (raw < end && json_isdigit(*raw)) // skip digits
            raw++;
    }

    return JTOK_NUMBER;
}

// Returns the closing quote of the string whose contents start at p, or end if
// there is none. A quote preceded by an odd number of backslashes is escaped.
static const char* findClosingQuote(const char* p, const char* end)
{
    const char* const start = p;
    while (p < end) {
        const char* const quote = static_cast<const char*>(std::memchr(p, '"', end - p));
        if (!quote)
            break;
        const char* first = quote;
        while (first > start && first[-1] == '\\')
            first--;
        if ((quote - first) % 2 == 0)
            return quote;
        p = quote + 1;
    }
    return end;
}

// Scans the string that starts with the quote at raw and, on success, advances
// raw past the closing quote.
// If the caller has found the end of the plain printable ASCII prefix of the
// string already, it passes it as plainEnd.
static enum jtokentype scanString(std::string& tokenVal, const char*& raw, const char* end,
                                  const char* plainEnd = nullptr)
{
    raw++;                                    // skip "

    // Most strings are plain printable ASCII: store those directly.
    const char *plainStart = raw;
    raw = plainEnd ? plainEnd : skipPlain(raw, end);
    if (raw < end && *raw == '"') {
        tokenVal.assign(plainStart, raw);
        raw++;                                // skip "
        return JTOK_STRING;
    }

    // The decoded string is never longer than the text between the quotes, so
    // it is built in a buffer of that size.
    const char* const stop = findClosingQuote(raw, end);
    if (stop == end)
        return JTOK_ERR;
    const size_t capacity = stop - plainStart;
    char stackBuf[256];
    std::string heapBuf;
    char* const base = capacity > sizeof(stackBuf) ? (heapBuf.resize(capacity), &heapBuf[0]) : stackBuf;
    std::memcpy(base, plainStart, raw - plainStart);
    JSONUTF8StringFilter writer(base + (raw - plainStart));

    while (true) {
        if (raw >= end || (unsigned char)*raw < 0x20)
            return JTOK_ERR;

        // Pass through a run of plain printable ASCII in one go
        const char *run = raw;
        raw = skipPlain(raw, end);
        if (raw != run) {
            writer.push_back_run(run, raw - run);
            continue;
        }

        if (*raw == '\\') {
            raw++;                            // skip backslash

            if (raw >= end)
                return JTOK_ERR;

            switch (*raw) {
            case '"':  writer.push_back('\"'); break;
            case '\\': writer.push_back('\\'); break;
            case '/':  writer.push_back('/'); break;
            case 'b':  writer.push_back('\b'); break;
            case 'f':  writer.push_back('\f'); break;
            case 'n':  writer.push_back('\n'); break;
            case 'r':  writer.push_back('\r'); break;
            case 't':  writer.push_back('\t'); break;

            case 'u': {
                unsigned int codepoint;
                if (raw + 1 + 4 >= end ||
                    hatoui(raw + 1, raw + 1 + 4, codepoint) !=
                           raw + 1 + 4)
                    return JTOK_ERR;
                writer.push_back_u(codepoint);
                raw += 4;
                break;
                }
            default:
                return JTOK_ERR;

            }

            raw++;                            // skip esc'd char
        }

        else if (*raw == '"') {
            raw++;                            // skip "
            break;                            // stop scanning
        }

        else {
            writer.push_back(static_cast<unsigned char>(*raw));
            raw++;
        }
    }

    if (!writer.finalize())
        return JTOK_ERR;
    tokenVal.assign(base, writer.end());
    return JTOK_STRING;
}

enum jtokentype getJsonToken(std::string& tokenVal, unsigned int& consumed,
                            const char *raw, const char *end)
{
    tokenVal.clear();
    consumed = 0;

    const char *rawStart = raw;

    while (raw < end && (json_isspace(*raw)))          // skip whitespace
        raw++;

    if (raw >= end)
        return JTOK_NONE;

    switch (*raw) {

    case '{':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_OBJ_OPEN;
    case '}':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_OBJ_CLOSE;
    case '[':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_ARR_OPEN;
    case ']':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_ARR_CLOSE;

    case ':':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_COLON;
    case ',':
        raw++;
        consumed = (raw - rawStart);
        return JTOK_COMMA;

    case 'n':
    case 't':
    case 'f':
        if (!strncmp(raw, "null", 4)) {
            raw += 4;
            consumed = (raw - rawStart);
            return JTOK_KW_NULL;
        } else if (!strncmp(raw, "true", 4)) {
            raw += 4;
            consumed = (raw - rawStart);
            return JTOK_KW_TRUE;
        } else if (!strncmp(raw, "false", 5)) {
            raw += 5;
            consumed = (raw - rawStart);
            return JTOK_KW_FALSE;
        } else
            return JTOK_ERR;

    case '-':
    case '0':
    case '1':
    case '2':
    case '3':
    case '4':
    case '5':
    case '6':
    case '7':
    case '8':
    case '9': {
        const char* const first = raw;
        const enum jtokentype tok = scanNumber(raw, end);
        if (tok == JTOK_NUMBER) {
            tokenVal.assign(first, raw);
            consumed = (raw - rawStart);
        }
        return tok;
        }

    case '"': {
        const enum jtokentype tok = scanString(tokenVal, raw, end);
        if (tok == JTOK_STRING)
            consumed = (raw - rawStart);
        return tok;
        }

    default:
        return JTOK_ERR;
    }
}

// Reads the next token at raw and advances raw past it on success. Structural
// tokens, strings and numbers, which make up most of a document, are scanned
// directly; anything else is handed to getJsonToken.
//
// The text of a plain string or of a number is returned in view, pointing into
// the input. Otherwise view.data() is null and a string token's value is in
// tokenVal.
static inline enum jtokentype nextToken(std::string& tokenVal, std::string_view& view, const char*& raw, const char* end)
{
    view = std::string_view{};
    const char* p = raw;
    while (p < end && json_isspace(*p))
        p++;

    if (p < end) {
        enum jtokentype structural = JTOK_NONE;
        switch (*p) {
        case '{': structural = JTOK_OBJ_OPEN; break;
        case '}': structural = JTOK_OBJ_CLOSE; break;
        case '[': structural = JTOK_ARR_OPEN; break;
        case ']': structural = JTOK_ARR_CLOSE; break;
        case ':': structural = JTOK_COLON; break;
        case ',': structural = JTOK_COMMA; break;
        case '"': {
            const char* const start = p + 1;
            const char* const stop = skipPlain(start, end);
            if (stop < end && *stop == '"') {
                view = std::string_view{start, static_cast<size_t>(stop - start)};
                raw = stop + 1;
                return JTOK_STRING;
            }
            const enum jtokentype tok = scanString(tokenVal, p, end, stop);
            if (tok == JTOK_STRING) raw = p;
            return tok;
            }
        case '-':
        case '0':
        case '1':
        case '2':
        case '3':
        case '4':
        case '5':
        case '6':
        case '7':
        case '8':
        case '9': {
            const char* const first = p;
            const enum jtokentype tok = scanNumber(p, end);
            if (tok == JTOK_NUMBER) {
                view = std::string_view{first, static_cast<size_t>(p - first)};
                raw = p;
            }
            return tok;
            }
        case 'n':
            if (end - p >= 4 && std::memcmp(p, "null", 4) == 0) {
                raw = p + 4;
                return JTOK_KW_NULL;
            }
            break;
        case 't':
            if (end - p >= 4 && std::memcmp(p, "true", 4) == 0) {
                raw = p + 4;
                return JTOK_KW_TRUE;
            }
            break;
        case 'f':
            if (end - p >= 5 && std::memcmp(p, "false", 5) == 0) {
                raw = p + 5;
                return JTOK_KW_FALSE;
            }
            break;
        default: break;
        }
        if (structural != JTOK_NONE) {
            raw = p + 1;
            return structural;
        }
    }

    unsigned int consumed;
    const enum jtokentype tok = getJsonToken(tokenVal, consumed, p, end);
    if (tok != JTOK_NONE && tok != JTOK_ERR)
        raw = p + consumed;
    return tok;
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

// Reads the plain string (see skipPlain) or the number at raw, which is not at
// the end. On success, returns its token, sets view to its text and advances
// raw past it. Otherwise returns JTOK_NONE and leaves raw alone.
static inline enum jtokentype scanPlainScalar(std::string_view& view, const char*& raw, const char* end)
{
    const char* p = raw;
    if (*p == '"') {
        const char* const start = p + 1;
        const char* const stop = skipPlain(start, end);
        if (stop == end || *stop != '"')
            return JTOK_NONE;
        view = std::string_view{start, static_cast<size_t>(stop - start)};
        raw = stop + 1;
        return JTOK_STRING;
    }
    if (*p == '-' || json_isdigit(*p)) {
        if (scanNumber(p, end) != JTOK_NUMBER)
            return JTOK_NONE;
        view = std::string_view{raw, static_cast<size_t>(p - raw)};
        raw = p;
        return JTOK_NUMBER;
    }
    return JTOK_NONE;
}

enum expect_bits : unsigned {
    EXP_OBJ_NAME = (1U << 0),
    EXP_COLON = (1U << 1),
    EXP_ARR_VALUE = (1U << 2),
    EXP_VALUE = (1U << 3),
    EXP_NOT_VALUE = (1U << 4),
};

#define expect(bit) (expectMask & (EXP_##bit))
#define setExpect(bit) (expectMask |= EXP_##bit)
#define clearExpect(bit) (expectMask &= ~EXP_##bit)

bool UniValue::read(std::string_view json)
{
    UniValue parsed;
    if (!parsed.read_impl(json)) {
        setNull();
        return false;
    }
    *this = std::move(parsed);
    return true;
}

bool UniValue::read_impl(std::string_view str_in)
{
    clear();

    uint32_t expectMask = 0;
    std::vector<UniValue*> stack;

    std::string tokenVal;
    std::string_view view;
    unsigned int consumed;
    enum jtokentype tok = JTOK_NONE;
    enum jtokentype last_tok = JTOK_NONE;
    const char* raw{str_in.data()};
    const char* end{raw + str_in.size()};

    do {
        last_tok = tok;

        // The comma after a value is by far the most common token that needs
        // no further processing. The members of an object and the elements of
        // an array that follow it, as long as their keys and values are plain
        // strings or numbers, are read here too, with the same effect as going
        // through the token switch below. Anything else is left to it.
        // The first member of a container, the keywords null, true and false,
        // the opening of nested containers and the closing of the container
        // are handled here too.
        bool restart = false;
        if (tok == JTOK_OBJ_OPEN || tok == JTOK_ARR_OPEN || expectMask == EXP_NOT_VALUE) {
            UniValue* const top = stack.back();
            const bool isObj = top->typ == VOBJ;
            bool first = tok == JTOK_OBJ_OPEN || tok == JTOK_ARR_OPEN;
            for (;;) {
                while (raw < end && json_isspace(*raw))
                    raw++;
                if (raw >= end)
                    break;
                if (!first && *raw == ',') {
                    raw++;
                    last_tok = JTOK_COMMA;
                    while (raw < end && json_isspace(*raw))
                        raw++;
                    if (raw >= end)
                        break;
                } else if (*raw == (isObj ? '}' : ']')) {
                    raw++;
                    stack.pop_back();
                    tok = isObj ? JTOK_OBJ_CLOSE : JTOK_ARR_CLOSE;
                    expectMask = EXP_NOT_VALUE;
                    restart = true;
                    break;
                } else if (!first) {
                    break;
                }
                first = false;
                if (isObj) {
                    expectMask = EXP_OBJ_NAME;
                    if (*raw != '"' || scanPlainScalar(view, raw, end) != JTOK_STRING)
                        break;
                    reserveFirst(top->keys);
                    top->keys.emplace_back(view.data(), view.size());
                    // A key is followed by a colon and a value.
                    while (raw < end && json_isspace(*raw))
                        raw++;
                    if (raw >= end || *raw != ':')
                        return false;
                    raw++;
                    expectMask = EXP_VALUE;
                    last_tok = JTOK_COLON;
                    while (raw < end && json_isspace(*raw))
                        raw++;
                    if (raw >= end)
                        break;
                } else {
                    expectMask = EXP_ARR_VALUE;
                }
                const enum jtokentype scalar = scanPlainScalar(view, raw, end);
                if (scalar != JTOK_NONE) {
                    reserveFirst(top->values);
                    top->values.emplace_back(scalar == JTOK_STRING ? VSTR : VNUM, view.data(), view.size());
                    last_tok = scalar;
                } else if (*raw == '{' || *raw == '[') {
                    const VType utyp = (*raw == '{' ? VOBJ : VARR);
                    raw++;
                    reserveFirst(top->values);
                    top->values.emplace_back(utyp);
                    stack.push_back(&(top->values.back()));
                    if (stack.size() > MAX_JSON_DEPTH)
                        return false;
                    expectMask = (utyp == VOBJ ? EXP_OBJ_NAME : EXP_ARR_VALUE);
                    tok = (utyp == VOBJ ? JTOK_OBJ_OPEN : JTOK_ARR_OPEN);
                    restart = true;
                    break;
                } else if (*raw == 'n' && end - raw >= 4 && std::memcmp(raw, "null", 4) == 0) {
                    raw += 4;
                    reserveFirst(top->values);
                    top->values.emplace_back();
                    last_tok = JTOK_KW_NULL;
                } else if (*raw == 't' && end - raw >= 4 && std::memcmp(raw, "true", 4) == 0) {
                    raw += 4;
                    reserveFirst(top->values);
                    top->values.emplace_back(VBOOL, "1", 1);
                    last_tok = JTOK_KW_TRUE;
                } else if (*raw == 'f' && end - raw >= 5 && std::memcmp(raw, "false", 5) == 0) {
                    raw += 5;
                    reserveFirst(top->values);
                    top->values.emplace_back(VBOOL);
                    last_tok = JTOK_KW_FALSE;
                } else {
                    break;
                }
                expectMask = EXP_NOT_VALUE;
            }
        }
        if (restart)
            continue;

        tok = nextToken(tokenVal, view, raw, end);
        if (tok == JTOK_NONE || tok == JTOK_ERR)
            return false;

        bool isValueOpen = jsonTokenIsValue(tok) ||
            tok == JTOK_OBJ_OPEN || tok == JTOK_ARR_OPEN;

        if (expect(VALUE)) {
            if (!isValueOpen)
                return false;
            clearExpect(VALUE);

        } else if (expect(ARR_VALUE)) {
            bool isArrValue = isValueOpen || (tok == JTOK_ARR_CLOSE);
            if (!isArrValue)
                return false;

            clearExpect(ARR_VALUE);

        } else if (expect(OBJ_NAME)) {
            bool isObjName = (tok == JTOK_OBJ_CLOSE || tok == JTOK_STRING);
            if (!isObjName)
                return false;

        } else if (expect(COLON)) {
            if (tok != JTOK_COLON)
                return false;
            clearExpect(COLON);

        } else if (!expect(COLON) && (tok == JTOK_COLON)) {
            return false;
        }

        if (expect(NOT_VALUE)) {
            if (isValueOpen)
                return false;
            clearExpect(NOT_VALUE);
        }

        switch (tok) {

        case JTOK_OBJ_OPEN:
        case JTOK_ARR_OPEN: {
            VType utyp = (tok == JTOK_OBJ_OPEN ? VOBJ : VARR);
            if (!stack.size()) {
                if (utyp == VOBJ)
                    setObject();
                else
                    setArray();
                stack.push_back(this);
            } else {
                UniValue *top = stack.back();
                reserveFirst(top->values);
                top->values.emplace_back(utyp);

                UniValue *newTop = &(top->values.back());
                stack.push_back(newTop);
            }

            if (stack.size() > MAX_JSON_DEPTH)
                return false;

            if (utyp == VOBJ)
                setExpect(OBJ_NAME);
            else
                setExpect(ARR_VALUE);
            break;
            }

        case JTOK_OBJ_CLOSE:
        case JTOK_ARR_CLOSE: {
            if (!stack.size() || (last_tok == JTOK_COMMA))
                return false;

            VType utyp = (tok == JTOK_OBJ_CLOSE ? VOBJ : VARR);
            UniValue *top = stack.back();
            if (utyp != top->getType())
                return false;

            stack.pop_back();
            clearExpect(OBJ_NAME);
            setExpect(NOT_VALUE);
            break;
            }

        case JTOK_COLON: {
            if (!stack.size())
                return false;

            UniValue *top = stack.back();
            if (top->getType() != VOBJ)
                return false;

            setExpect(VALUE);
            break;
            }

        case JTOK_COMMA: {
            if (!stack.size() ||
                (last_tok == JTOK_COMMA) || (last_tok == JTOK_ARR_OPEN))
                return false;

            UniValue *top = stack.back();
            if (top->getType() == VOBJ)
                setExpect(OBJ_NAME);
            else
                setExpect(ARR_VALUE);
            break;
            }

        case JTOK_KW_NULL:
        case JTOK_KW_TRUE:
        case JTOK_KW_FALSE: {
            if (!stack.size()) {
                UniValue tmpVal;
                if (tok != JTOK_KW_NULL)
                    tmpVal.setBool(tok == JTOK_KW_TRUE);
                *this = std::move(tmpVal);
                break;
            }

            UniValue *top = stack.back();
            reserveFirst(top->values);
            switch (tok) {
            case JTOK_KW_TRUE:
                top->values.emplace_back(VBOOL, "1", 1);
                break;
            case JTOK_KW_FALSE:
                top->values.emplace_back(VBOOL);
                break;
            default:
                top->values.emplace_back();
                break;
            }

            setExpect(NOT_VALUE);
            break;
            }

        case JTOK_NUMBER: {
            if (!stack.size()) {
                *this = UniValue(VNUM, std::string{view});
                break;
            }

            UniValue *top = stack.back();
            reserveFirst(top->values);
            top->values.emplace_back(VNUM, view.data(), view.size());

            setExpect(NOT_VALUE);
            break;
            }

        case JTOK_STRING: {
            if (expect(OBJ_NAME)) {
                UniValue *top = stack.back();
                reserveFirst(top->keys);
                if (view.data())
                    top->keys.emplace_back(view.data(), view.size());
                else
                    top->keys.push_back(std::move(tokenVal));
                clearExpect(OBJ_NAME);
                // The colon after a key is read here, with the same effect as
                // going through the token switch for it.
                while (raw < end && json_isspace(*raw))
                    raw++;
                if (raw < end && *raw == ':') {
                    raw++;
                    expectMask = EXP_VALUE;
                    tok = JTOK_COLON;
                    break;
                }
                setExpect(COLON);
            } else {
                if (!stack.size()) {
                    *this = UniValue(VSTR, view.data() ? std::string{view} : std::move(tokenVal));
                    break;
                }
                UniValue *top = stack.back();
                reserveFirst(top->values);
                if (view.data())
                    top->values.emplace_back(VSTR, view.data(), view.size());
                else
                    top->values.emplace_back(VSTR, std::move(tokenVal));
            }

            setExpect(NOT_VALUE);
            break;
            }

        default:
            return false;
        }
    } while (!stack.empty ());

    /* Check that nothing follows the initial construct (parsed above).  */
    tok = getJsonToken(tokenVal, consumed, raw, end);
    if (tok != JTOK_NONE)
        return false;

    return true;
}
