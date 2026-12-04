"inf"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"nan"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"-inf"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"infinity"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"1e"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"0x1P-1"	0.5	true	0.5
" 0x10 "	16	true	16
"1e+"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"+5"	5	true	5
"--5"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"0x-1"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"1.5e3"	1500	true	1500
"0x1.8p1"	3	true	3
"0X1F"	31	true	31
"0x.8"	0.5	true	0.5
"1e309"	inf	true	inf
"-0"	-0	true	0
"."	nil	false	numbers.lua:2: cannot perform add operation between string and number
"e5"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"0x1e"	30	true	30
"\v5\f"	5	true	5
"5\x00"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"1 "	1	true	1
"0b1"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"1d"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"1.2.3"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"0xg"	nil	false	numbers.lua:2: cannot perform add operation between string and number
"  -.5e-2  "	-0.005	true	-0.005
2	-2	3	1	35	35	false	false	nil	16	16
10	16	100	true	11
