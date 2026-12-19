// Copyright 2014 BitPay Inc.
// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>

#include <charconv>
#include <cmath>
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

void UniValue::setInt(uint64_t val_)
{
    // Decimal digits are always a valid JSON number, no need to validate.
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), val_);
    clear();
    typ = VNUM;
    val.assign(buf, res.ptr);
}

void UniValue::setInt(int64_t val_)
{
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), val_);
    clear();
    typ = VNUM;
    val.assign(buf, res.ptr);
}

void UniValue::setFloat(double val_)
{
    if (std::isfinite(val_)) {
        // Same as streaming with setprecision(16); finite output is always a valid JSON number.
        char buf[64];
        const auto res = std::to_chars(buf, buf + sizeof(buf), val_, std::chars_format::general, 16);
        clear();
        typ = VNUM;
        val.assign(buf, res.ptr);
        return;
    }

    std::ostringstream oss;

    oss << std::setprecision(16) << val_;

    return setNumStr(oss.str());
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

bool UniValue::findKey(const std::string& key, size_t& retIdx) const
{
    for (size_t i = 0; i < keys.size(); i++) {
        if (keyEquals(keys[i], key)) {
            retIdx = i;
            return true;
        }
    }

    return false;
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

    return values.at(index);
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
    const std::string* const first = keys.data();
    const std::string* const last = first + keys.size();
    for (const std::string* k = first; k != last; ++k) {
        if (keyEquals(*k, key)) {
            return values.at(k - first);
        }
    }
    return NullUniValue;
}

void UniValue::reserve(size_t new_cap)
{
    values.reserve(new_cap);
    if (typ == VOBJ) {
        keys.reserve(new_cap);
    }
}
