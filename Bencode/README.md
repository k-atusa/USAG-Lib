## Bencode

Base64 기반으로 이진 데이터를 텍스트로 인코딩합니다. 구분자를 사용해 인코딩 결과를 나눌 수 있습니다.
비밀번호 처리 시 유니코드 정규화로 일관된 처리가 가능하며 강도 어림 함수를 제공합니다.

Encodes binary data into text using Base64. Using spliter will divide encode result. 
Unicode normalization ensures consistent handling of passwords, and it provides password strength estimate function.

spliter options: `!, @, #, $, %, ^, &, *, ~, |`

#### python
```py
def Encode64(data: bytes, spliter: str = "", linenum: int = 40, colnum: int = 10) -> str
def Decode64(data: str, spliter: str = "") -> bytes:
def NormPW(pw: str) -> bytes
def ScorePW(pw: bytes) -> int
```

#### javascript
```js
function Encode64(data: Uint8Array, spliter: str = "", linenum: number = 40, colnum: number = 10): string
function Decode64(data: string, spliter: str = ""): Uint8Array
function NormPW(pw: string): Uint8Array
function ScorePW(pw: Uint8Array): number
```

#### golang
```go
func Encode64(data []byte, spliter string, linenum int, colnum int) (string, error)
func Decode64(data string, spliter string) ([]byte, error)
func NormPW(pw string) []byte
func ScorePW(pw []byte) int
```

#### java
```java
class Bencode {
    String Encode64(byte[] data, String spliter, int linenum, int colnum)
    byte[] Decode64(String data, String spliter)
    byte[] NormPW(String pw)
    int ScorePW(byte[] pw)
}
```

#### Strength Estimate

Password strength estimate function returns score of UTF-8 encoded bytes with `S = 2N + U + D` formula.

- N: Length of unicode code points
- U: Number of unique byte counted
- D: Difference score, +0 for same previous difference, +1 for same absolute, +2 for different
- Assumed threshold for normal is 44 and admin is 56