package message

import "testing"

func FuzzParseAndExtract(f *testing.F) {
	f.Add([]byte("From: a@example.org\r\nSubject: hi\r\n\r\nHello"))
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--x--\r\n"))
	f.Add([]byte("Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBAoAAAAAAA=="))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data)
		if err != nil {
			return
		}
		ex := Extract(m)
		_ = ex.VisibleText
		_ = ex.HiddenText
		_ = ex.ClassifierInput
	})
}

func FuzzDecodeCharsetAndNormalize(f *testing.F) {
	f.Add([]byte("hello"), "utf-8")
	f.Add([]byte{0x80, 0xff}, "windows-1252")
	f.Add([]byte("I\u200bgnore"), "")
	f.Fuzz(func(t *testing.T, data []byte, charset string) {
		text := decodeCharset(data, charset)
		_ = Normalize(text)
	})
}
