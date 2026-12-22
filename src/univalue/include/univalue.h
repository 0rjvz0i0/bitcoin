// Copyright 2014 BitPay Inc.
// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_UNIVALUE_INCLUDE_UNIVALUE_H
#define BITCOIN_UNIVALUE_INCLUDE_UNIVALUE_H

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

struct UniValueOutput;
class UniValue;
extern const UniValue NullUniValue;

// NOLINTNEXTLINE(misc-no-recursion)
class UniValue {
public:
    enum VType { VNULL, VOBJ, VARR, VSTR, VNUM, VBOOL, };

    class type_error : public std::runtime_error
    {
        using std::runtime_error::runtime_error;
    };

    UniValue() { typ = VNULL; }
    UniValue(UniValue::VType type) : typ{type} {}
    UniValue(UniValue::VType type, std::string str) : typ{type}, val{std::move(str)} {}
    UniValue(UniValue::VType type, const char* data, size_t size) : typ{type}, val(data, size) {}
    template <typename Ref, typename T = std::remove_cv_t<std::remove_reference_t<Ref>>,
              std::enable_if_t<std::is_floating_point_v<T> ||                      // setFloat
                                   std::is_same_v<bool, T> ||                      // setBool
                                   std::is_signed_v<T> || std::is_unsigned_v<T> || // setInt
                                   std::is_constructible_v<std::string, T>,        // setStr
                               bool> = true>
    UniValue(Ref&& v) : val(InitialStr<T>(std::forward<Ref>(v)))
    {
        // A new value is empty already: no need to clear it first.
        if constexpr (std::is_same_v<bool, T>) {
            typ = VBOOL;
            if (v) val = "1";
        } else if constexpr (std::is_floating_point_v<T> || std::is_signed_v<T> || std::is_unsigned_v<T>) {
            typ = VNUM;
        } else {
            typ = VSTR;
        }
    }

    void clear();

    void setNull();
    void setBool(bool val);
    void setNumStr(std::string str);
    void setInt(uint64_t val);
    void setInt(int64_t val);
    void setInt(int val_) { return setInt(int64_t{val_}); }
    void setFloat(double val);
    void setStr(std::string str);
    void setArray();
    void setObject();

    enum VType getType() const { return typ; }
    const std::string& getValStr() const { return val; }
    bool empty() const { return (values.size() == 0); }

    size_t size() const { return values.size(); }

    void reserve(size_t new_cap);

    void getObjMap(std::map<std::string,UniValue>& kv) const;
    bool checkObject(const std::map<std::string,UniValue::VType>& memberTypes) const;
    const UniValue& operator[](const std::string& key) const;
    const UniValue& operator[](size_t index) const
    {
        if ((typ != VOBJ && typ != VARR) || index >= values.size())
            return NullUniValue;
        return values[index];
    }
    bool exists(const std::string& key) const { size_t i; return findKey(key, i); }

    bool isNull() const { return (typ == VNULL); }
    bool isTrue() const { return (typ == VBOOL) && valIsOne(); }
    bool isFalse() const { return (typ == VBOOL) && !valIsOne(); }
    bool isBool() const { return (typ == VBOOL); }
    bool isStr() const { return (typ == VSTR); }
    bool isNum() const { return (typ == VNUM); }
    bool isArray() const { return (typ == VARR); }
    bool isObject() const { return (typ == VOBJ); }

    void push_back(UniValue val);
    void push_backV(const std::vector<UniValue>& vec);
    template <class It>
    void push_backV(It first, It last);

    void pushKVEnd(std::string key, UniValue val);
    void pushKV(const std::string& key, UniValue val) { pushKVImpl(key, std::move(val)); }
    void pushKV(std::string&& key, UniValue val) { pushKVImpl(std::move(key), std::move(val)); }
    void pushKVs(UniValue obj);

    std::string write(unsigned int prettyIndent = 0,
                      unsigned int indentLevel = 0) const;

    /// Parse JSON; set value to null on failure.
    [[nodiscard]] bool read(std::string_view json);

private:
    UniValue::VType typ;
    std::string val;                       // numbers are stored as C++ strings
    std::vector<std::string> keys;
    std::vector<UniValue> values;

    // The number text of an integer; decimal digits are always a valid JSON number.
    template <typename Int>
    static std::string IntStr(Int v)
    {
        char buf[24];
        const auto res = std::to_chars(buf, buf + sizeof(buf), v);
        return std::string(buf, res.ptr);
    }
    static std::string FloatStr(double v);

    // The initial text of a value built from v: the string itself for string
    // types, the number text for numbers, empty for booleans.
    template <typename T, typename Ref>
    static std::string InitialStr(Ref&& v)
    {
        if constexpr (std::is_same_v<bool, T>) {
            return std::string{};
        } else if constexpr (std::is_floating_point_v<T>) {
            return FloatStr(v);
        } else if constexpr (std::is_signed_v<T>) {
            return IntStr(int64_t{v});
        } else if constexpr (std::is_unsigned_v<T>) {
            return IntStr(uint64_t{v});
        } else {
            return std::string(std::forward<Ref>(v));
        }
    }
    // Containers are usually filled with several elements: start with a small
    // capacity instead of reallocating at sizes 1, 2, 4 and 8. Sized so that the
    // values of most containers fit without reallocating, while a vector of
    // values stays within the allocator's small-block cache.
    template <typename T>
    static void reserveInitial(std::vector<T>& vec)
    {
        if (vec.capacity() == 0) vec.reserve(sizeof(T) > 64 ? 11 : 13);
    }

    template <typename Key>
    void pushKVImpl(Key&& key, UniValue&& val);

    // Store a number in val and make this a number. They do not clear keys and
    // values, which the callers have to do unless the value is new.
    void assignInt(uint64_t val_);
    void assignInt(int64_t val_);
    void assignFloat(double val_);

    void checkType(const VType& expected) const
    {
        if (typ != expected) throwTypeError(expected);
    }
    [[noreturn]] void throwTypeError(const VType& expected) const;
    bool findKey(const std::string& key, size_t& retIdx) const;
    bool valIsOne() const { return val.size() == 1 && val[0] == '1'; }
    [[noreturn]] void throwNotContainer() const;

    template <typename T>
    static T loadWord(const char* p)
    {
        T x;
        std::memcpy(&x, p, sizeof(x));
        return x;
    }

    // Returns the index of the first of the count keys that equals key, or count
    // if there is none. Keys of 4 to 16 bytes are compared as two overlapping
    // words, which together cover every byte.
    static size_t findKeyIndex(const std::string* first, size_t count, std::string_view key)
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
                const std::string& c = first[i];
                if (c.size() == n && (n == 0 || (c[0] == kd[0] && c[n - 1] == kd[n - 1] &&
                                                 std::memcmp(c.data(), kd, n) == 0))) {
                    return i;
                }
            }
        }
        return count;
    }

    void writeValue(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const;
    void writeArray(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const;
    void writeObject(unsigned int prettyIndent, unsigned int indentLevel, UniValueOutput& s) const;
    /// Internal parser: May leave this value in an invalid state on failure.
    [[nodiscard]] bool read_impl(std::string_view str_in);

public:
    // Strict type-specific getters, these throw std::runtime_error if the
    // value is of unexpected type
    const std::vector<std::string>& getKeys() const
    {
        checkType(VOBJ);
        return keys;
    }
    const std::vector<UniValue>& getValues() const
    {
        if (typ != VOBJ && typ != VARR) throwNotContainer();
        return values;
    }
    template <typename Int>
    Int getInt() const;
    bool get_bool() const
    {
        checkType(VBOOL);
        return valIsOne();
    }
    const std::string& get_str() const
    {
        checkType(VSTR);
        return val;
    }
    double get_real() const;
    const UniValue& get_obj() const
    {
        checkType(VOBJ);
        return *this;
    }
    const UniValue& get_array() const
    {
        checkType(VARR);
        return *this;
    }

    enum VType type() const { return getType(); }
    const UniValue& find_value(std::string_view key) const;
};

inline const UniValue& UniValue::find_value(std::string_view key) const
{
    const size_t i = findKeyIndex(keys.data(), keys.size(), key);
    if (i != keys.size()) return values[i];
    return NullUniValue;
}

inline void UniValue::push_back(UniValue val)
{
    checkType(VARR);

    reserveInitial(values);
    values.push_back(std::move(val));
}

inline void UniValue::pushKVEnd(std::string key, UniValue val)
{
    checkType(VOBJ);

    reserveInitial(keys);
    reserveInitial(values);
    keys.push_back(std::move(key));
    values.push_back(std::move(val));
}

template <typename Key>
inline void UniValue::pushKVImpl(Key&& key, UniValue&& val)
{
    checkType(VOBJ);

    // The first member of an object cannot have a duplicate.
    if (!keys.empty()) {
        const size_t idx = findKeyIndex(keys.data(), keys.size(), key);
        if (idx != keys.size()) {
            values[idx] = std::move(val);
            return;
        }
    }
    reserveInitial(keys);
    reserveInitial(values);
    keys.push_back(std::forward<Key>(key));
    values.push_back(std::move(val));
}

template <class It>
void UniValue::push_backV(It first, It last)
{
    checkType(VARR);
    values.insert(values.end(), first, last);
}

template <typename Int>
Int UniValue::getInt() const
{
    static_assert(std::is_integral_v<Int>);
    checkType(VNUM);
    Int result;
    const auto [first_nonmatching, error_condition] = std::from_chars(val.data(), val.data() + val.size(), result);
    if (first_nonmatching != val.data() + val.size() || error_condition != std::errc{}) {
        throw std::runtime_error("JSON integer out of range");
    }
    return result;
}

enum jtokentype {
    JTOK_ERR        = -1,
    JTOK_NONE       = 0,                           // eof
    JTOK_OBJ_OPEN,
    JTOK_OBJ_CLOSE,
    JTOK_ARR_OPEN,
    JTOK_ARR_CLOSE,
    JTOK_COLON,
    JTOK_COMMA,
    JTOK_KW_NULL,
    JTOK_KW_TRUE,
    JTOK_KW_FALSE,
    JTOK_NUMBER,
    JTOK_STRING,
};

extern enum jtokentype getJsonToken(std::string& tokenVal,
                                    unsigned int& consumed, const char *raw, const char *end);
extern const char *uvTypeName(UniValue::VType t);

static inline bool jsonTokenIsValue(enum jtokentype jtt)
{
    switch (jtt) {
    case JTOK_KW_NULL:
    case JTOK_KW_TRUE:
    case JTOK_KW_FALSE:
    case JTOK_NUMBER:
    case JTOK_STRING:
        return true;

    default:
        return false;
    }

    // not reached
}

static inline bool json_isspace(int ch)
{
    switch (ch) {
    case 0x20:
    case 0x09:
    case 0x0a:
    case 0x0d:
        return true;

    default:
        return false;
    }

    // not reached
}

extern const UniValue NullUniValue;

#endif // BITCOIN_UNIVALUE_INCLUDE_UNIVALUE_H
