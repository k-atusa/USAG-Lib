import Bencode

data = [b"", b"abc", "라이브러리 테스트 코드입니다.".encode("utf-8"), b"ABCD"*64]

for i in data:
    en = Bencode.Encode64(i)
    print(en)
    print(i == Bencode.Decode64(en))

    en = Bencode.Encode64(i, spliter="#", linenum=8, colnum=3)
    print(en)
    print(i == Bencode.Decode64(en, spliter="#"))

for i in Bencode.NormPW("한글 테스트"):
    print(i, end=" ") # 237 149 156 234 184 128 32 237 133 140 236 138 164 237 138 184
print("")

for i in ["", "0", "ab", "P@ssw0rd", "한글패스워드"]:
    print(i, Bencode.ScorePW(i.encode(encoding="utf-8"))) # 0 3 6 35 58