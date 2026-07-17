package form

import "testing"

func TestParseFormAndCSRF(t *testing.T) {
	html := `
<html><form name="login" method="post" action="/login">
<input type="hidden" name="csrf_token" value="abc123"/>
<input type="text" name="user" value=""/>
<input type="password" name="password"/>
<input type="submit" name="go" value="Go"/>
</form></html>`
	forms := Parse(html)
	if len(forms) != 1 {
		t.Fatalf("forms %d", len(forms))
	}
	if forms[0].Method != "POST" || forms[0].Fields["user"] != "" {
		t.Fatalf("%#v", forms[0])
	}
	n, v := FindToken(forms[0])
	if n != "csrf_token" || v != "abc123" {
		t.Fatalf("token %s=%s", n, v)
	}
}
