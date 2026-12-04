local cases = {"inf", "nan", "-inf", "infinity", "1e", "0x1P-1", " 0x10 ", "1e+", "+5", "--5", "0x-1", "1.5e3", "0x1.8p1", "0X1F", "0x.8", "1e309", "-0", ".", "e5", "0x1e", "\v5\f", "5\0", "1 ", "0b1", "1d", "1.2.3", "0xg", "  -.5e-2  "}
for _, c in ipairs(cases) do print(string.format("%q", c), tonumber(c), pcall(function() return c + 0 end)) end
print(tonumber("10", 2), tonumber("-10", 2), tonumber(" 11 ", 2), tonumber("1.0", 10), tonumber("z", 36), tonumber("Z", 36), pcall(tonumber, "1", 1), pcall(tonumber, "1", 37), tonumber("", 10), tonumber(10, 16), tonumber("0x10", 16))
print(010, 0x10, 1e2, 3 == 3.0, 0xA + 1)
