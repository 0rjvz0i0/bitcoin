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

// Appends the quoted and escaped form of inS to outS.
static void append_json_string(const std::string& inS, std::string& outS)
{
    outS += '"';

    const size_t size = inS.size();
    const char* const data = inS.data();
    size_t run_start = 0;
    size_t i = 0;
    while (i < size) {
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
