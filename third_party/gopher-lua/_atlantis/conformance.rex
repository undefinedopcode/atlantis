swap = 2, 1
swap3 = 3, 1, 2
swapidx = 2, 20
closure_pcall = 2
closure_loop = 1, 2, 3
dead_loop = 0
paren_call = 1
ctor_calls = 4
ctor_calls2 = 2
ctor_big = 57, 57
for_next = 3
for_load = 6
concat_range = "2,3"
concat_empty = ""
concat_bad ! invalid value (table) at index 2 in table for concat
concat_big = 100000
gsub_tbl = "HI world", 2
gsub_false = "abc", 3
gsub_num = "a5c", 1
gsub_pct = "a%bbc", 1
gsub_badrepl ! invalid capture index
gsub_n = "bba", 2
gsub_anchor = "baa", 1
gsub_empty = "-a-b-c-", 4
gmatch = "a1 b2"
gmatch_anchor = 0
byte = 99, 97, 98, 99
byte0 = 0
find_plain = 2, 2
find_init = nil, 4, 4, 3
find_neg = 3, 3
match_cap = "key", "val"
match_pos = 3, 5
frontier = 1, 3
frontier2 = "X X", 2
balance = "(a(b)c)"
sub = "ell", "he", "hello", ""
rep = "ababab", "", ""
char = "Hi"
char_bad ! bad argument #1 to char (invalid value)
upper = "ABC", "abc", 3, "cba"
fmt_d = "3"
fmt_d_nan ! bad argument #2 to format (number has no integer representation)
fmt_d_inf = "9223372036854775807"
fmt_q = "\"a\\nb\\x00c\\\"\""
fmt_g = "1e+20  3.14 ff FF 10 1.234568e+04 nil %"
fmt_s_num = "1 1.5"
fmt_c = "AB"
fmt_i = "    a|"
fmt_missing = "%!d(MISSING)"
tostr = "9.223372036854776e+18", "1000000000000000", "10000000000000000", "-0", "nan", "inf", "-inf", "0.1"
tostr2 = "100", "1e+100", "123456789012", "9007199254740992"
huge = inf, -inf
tonumber = 16, 10, nil, nil, 100, nil, nil, 0.5, 5
tonumber_base = 255, 511, 1295, nil, 1.5
tonumber_hexfloat = 16, 1.5
tonumber_ws = 5, nil, -16
coerce = 10, 16, 10, "10"
coerce_bad ! cannot perform add operation between string and number
arith = 1, 2, -2, 1.5, 1024, 3.5, true
mod0 = "nan", "1"
floor = -4, -3, 3, 1, -1
modf = 3, -3, -0.7000000000000002
minmax = 5, 2, 2
random0 = false, "conformance.lua:80: bad argument #1 to (anonymous) (interval is empty)"
random_range = true
random_bad ! bad argument #2 to random (interval is empty)
randomseed = true
numfor = 8
numfor_step0 = "none"
intdiv_like = 2147483648, 2147483649, -2147483648
cmp = true, true, true, true
cmp_bad ! attempt to compare number with string
neg0 = -inf
maxn = 10
unpack = 2, 3
unpack_nil = 3
insert = "0,1,2,5"
insert_bad = 
remove = 1, "2,3"
sort = "1,2,3", "3,2,1"
sort_bad ! attempt to compare string with number
len_border = 4
next_order = "1,2,3"
ipairs_stop = 2
rawlen = true, 5
select_neg = 3
select_bad ! bad argument #1 to select (index out of range)
getn = 2
meta_index = "x!"
meta_call = 42
meta_eq = true
meta_lt = true
meta_concat = "cat", "cat"
meta_tostring = "T!"
meta_len = 9
meta_protect = "locked", false, "conformance.lua:114: cannot change a protected metatable"
meta_newindex = 4
meta_unm = "neg"
co_basic = 2, 10, "dead"
co_dead = false, "can not resume a dead thread"
co_wrap_err ! boom
co_running = true
co_yield_main ! can not yield from outside of a coroutine
co_status = true, "running"
co_err_obj = false, "table", 1
co_pcall_yield = false, "can not resume a dead thread"
co_resume_self = true, false, "can not resume a running thread"
error_level = "F:128: lvl"
error_nonstr = "table"
error_nil = false, "conformance.lua:130: bad argument #1 to (anonymous) (value expected)"
error_num = false, 42
xpcall = false, "handled"
assert_msg = false, "conformance.lua:133: amsg"
assert_ret = 1, 2, 3
assert_nomsg = false, "conformance.lua:135: assertion failed!"
call_nil ! attempt to call a non-function object
index_nil ! attempt to index a non-table object(nil) with key 'y'
arith_nil ! cannot perform add operation between nil and number
concat_nil ! cannot perform concat operation between string and nil
recursion ! stack overflow
tostring_fn = "function: ADDR"
type = "nil", "function", "table", "string", "number", "boolean", "thread"
string_meta = "xxx", 3
loadstring_err = nil, "<string> at EOF:   syntax error\n"
loadstring_env = 7
getfenv = "table", true
vararg = 3, 1, nil, 1, nil, 3
vararg_arg = 2
long_string = "line1\na]]b"
escapes = "ABx41z   B"
goto = true
int_keys = "a", "b"
nan_key ! table index is NaN
nil_key ! table index is nil
os_time = "number", true, "number"
os_date = "1970-01-01"
os_date_t = 1970, 1, 2, 6, 0
os_getenv = true
string_lib = 2, "5"
math_misc = 4, true, 0, 1, 8, 2, 8
frexp = 0.5
hex_lit = 255, 10
float_lit = 100, 0.5, 3
str_cmp_embedded0 = true, 3
upvalue_shared = 2
multret_middle = 1, 1, 2
method_call = 7
string_index = function: ADDR
while_repeat = 4
and_or = false, false, 2, 3
not_eq = false, false, false
concat_num = "12", "1.5"
print_tostring = "PT"
