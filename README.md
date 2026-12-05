# web-log-attack-scanner

A python script that reads a web server access log (apache/nginx combined format) and flags requests that look like attacks.

My failed-login-detector repo does a similar thing for ssh logs - this one is for web requests instead. Different log, different attacks.

## what it catches

- **path traversal** - stuff like `GET /../../../../etc/passwd`
- **sql injection probes** - `' OR '1'='1`, `UNION SELECT` and friends hiding in URLs
- **sensitive file scanning** - bots poking at `/wp-login.php`, `/.env`, `/.git/config`, `/phpmyadmin/`
- **scanner user-agents** - requests that honestly announce themselves as sqlmap, nikto etc (yes, real bots really do this)

URLs get url-decoded first, so `%20OR%201=1` doesn't sneak past. At the end it counts flagged requests per IP so you can see who is noisiest.

## run it

```
python3 log_scanner.py sample-access.log
```

## the sample

`sample-access.log` is made up by me, not from a real site. The IPs are RFC 5737 documentation ranges so they belong to nobody. It has normal browsing mixed with the four attack types. `example-output.txt` is the real output - 8 flagged out of 13 requests, and the normal traffic was left alone.

## what I learned

- access logs tell you a LOT. the user-agent alone gives away lazy scanners
- url encoding exists partly so attacks don't look like attacks in the log, you have to decode before matching
- signature matching is the same idea as Snort/Suricata rules, just way smaller

## honest limits

- signature lists are never finished, this catches known-boring patterns only
- a smart attacker changes the user-agent and encodes twice (double decoding isn't handled)
- doesn't know what the site actually serves, so no false-positive tuning
