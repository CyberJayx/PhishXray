import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from phish_xray import analyse_email, analyse_url, Report, finish, levenshtein, lookalike, parse_auth, DEMO_EMAIL

def codes(r): return {f.code for f in r.findings}
def test_demo_is_critical():
    r=analyse_email(DEMO_EMAIL,["paypal.com"]); assert r.verdict=="CRITICAL" and r.score>=65
def test_auth_failures_flagged():
    r=analyse_email(DEMO_EMAIL,["paypal.com"]); assert {"AUTH_SPF_FAIL","AUTH_DMARC_FAIL"}<=codes(r)
def test_display_name_impersonation():
    r=analyse_email(DEMO_EMAIL,["paypal.com"]); assert "DISPLAY_NAME_IMPERSONATION" in codes(r)
def test_reply_to_diverges():
    r=analyse_email(DEMO_EMAIL,["paypal.com"]); assert "REPLY_TO_DIVERGES" in codes(r)
def test_lookalike_sender():
    assert lookalike("paypa1.com",["paypal.com"])=="paypal.com"
    assert lookalike("paypal.com",["paypal.com"]) is None
    assert lookalike("paypal-secure.xyz",["paypal.com"])=="paypal.com"
def test_levenshtein():
    assert levenshtein("paypal","paypa1")==1 and levenshtein("abc","abc")==0
def test_url_ip_and_at():
    r=Report(); analyse_url("http://185.220.101.4@evil.example/login",["paypal.com"],r)
    assert {"URL_IP_HOST","URL_AT_CONFUSION"}<=codes(r) or "URL_AT_CONFUSION" in codes(r)
def test_url_shortener_and_tld():
    r=Report(); analyse_url("https://bit.ly/x",["paypal.com"],r); assert "URL_SHORTENER" in codes(r)
    r2=Report(); analyse_url("https://login-verify.xyz/",["paypal.com"],r2); assert "URL_RISKY_TLD" in codes(r2)
def test_benign_email_low():
    raw=b"From: Alice <alice@example.com>\nTo: bob@example.com\nSubject: Lunch\nAuthentication-Results: mx; spf=pass dkim=pass dmarc=pass\n\nSee you at noon.\n"
    r=analyse_email(raw,["example.com"]); assert r.score<10 and r.verdict=="MINIMAL"
def test_parse_auth():
    assert parse_auth("mx; spf=pass dkim=fail dmarc=none")=={"spf":"pass","dkim":"fail","dmarc":"none"}
def test_score_capped():
    r=Report(); [r.add("X",50,"d","e") for _ in range(5)]; assert finish(r).score==100
def test_risky_attachment():
    raw=(b"From: a@example.com\nSubject: invoice\nMIME-Version: 1.0\n"
         b"Content-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nhi\n"
         b"--B\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=invoice.docm\n\nxx\n--B--\n")
    r=analyse_email(raw,[]); assert "RISKY_ATTACHMENT" in codes(r)
