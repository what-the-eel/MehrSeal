# Security policy

MehrSeal is a training project and does not promise production security review.

Please report format parsing, authentication or unsafe file writing problems by private
channel of the exercise owner. Do not attach real confidential data to issue tracker.

The following are not accepted as security features:

- the `veil` text transform;
- Base85 encoding;
- compression;
- changing file extension.

Only the authenticated AES-GCM container is intended to protect content, and even this code
must receive independent review before serious use.
