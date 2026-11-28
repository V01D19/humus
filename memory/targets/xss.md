# XSS Checklist

- [ ] Output context identified (HTML, attribute, URL, JS, CSS).
- [ ] Context-appropriate canary used.
- [ ] Execution confirmed in a real browser.
- [ ] Stored persistence and victim view proven.
- [ ] DOM source -> sink trace captured.
- [ ] CSP checked and bypass assessed.
- [ ] Victim interaction requirement stated.
- [ ] Self-XSS excluded.

Report the minimum payload that executes without harming users.
