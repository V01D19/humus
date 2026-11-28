# XXE Checklist

- [ ] XML/SVG/office/SAML parser identified.
- [ ] Internal entity expansion confirmed.
- [ ] Local file entity tested with a benign file.
- [ ] Parameter entity / error-based exfiltration assessed.
- [ ] SSRF via external entity tested only with a controlled listener.
- [ ] Parser rejects DTD? Recorded.
- [ ] Minimum file-read proof captured.

Stop at one redacted file. Do not exfiltrate secrets.
