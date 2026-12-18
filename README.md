# PassForge: Random Password Generator

**Problem:** users create weak and predictable passwords, and reuse them.
**Solution:** a web tool that generates cryptographically random passwords and passphrases, measures
their strength in bits of entropy, and analyzes passwords users already have.

## Features
- Password generator: length 8-128, upper/lower/digits/symbols, avoid look-alike characters
- Passphrase generator: 3-10 random words, separator, capitalization, optional number
- Uses Python's `secrets` module (CSPRNG), guarantees one character of each selected type
- Entropy, strength rating and estimated offline brute-force time
- Password checker: flags common passwords (including leetspeak such as `P@ssw0rd`), sequences,
  keyboard patterns, repeats and years
- One-click copy, show/hide, light and dark mode
- Privacy: nothing is stored or logged, responses are sent with `Cache-Control: no-store`

## Run
```bash
pip install -r requirements.txt
python app.py      # open http://127.0.0.1:5001
python tests.py    # run the unit tests
```

## Notes
Passphrases use the EFF large wordlist (7,776 words, CC BY 3.0, https://www.eff.org/dice), about 12.9 bits per word.

Crack-time estimates assume 10 billion guesses per second against a fast hash. They are estimates, not guarantees.
Use a password manager to store generated passwords and enable multi-factor authentication.

## Future scope
Breach check via Have I Been Pwned k-anonymity API, browser extension, password manager export,
custom word lists, multi-language passphrases, Docker deployment.
