# Third-party notices: embedded Tor runtime

The linux/amd64 boringproxy binary embeds a minimal runtime extracted from the
official Tor Expert Bundle published by the Tor Project:

- Artifact: `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz`
- Source: <https://dist.torproject.org/torbrowser/16.0.4/tor-expert-bundle-linux-x86_64-16.0.4.tar.gz>
- Artifact SHA-256: `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7`
- Embedded files: `tor` 0.4.9.18, `libevent-2.1.so.7`,
  `libssl.so.3`, `libcrypto.so.3` (the binary and the libraries it loads
  from its own directory; GeoIP data and pluggable transports are omitted).
- Embedded archive SHA-256: `6b335d77f377f9751506f89c7e00d75d955ac87ff1ce996894c5d73eb02cba7c`

License information for these upstream components:

- Tor: the binary reports that it is covered by the GNU General Public License
  v3 (<https://www.gnu.org/licenses/gpl-3.0.en.html>). Tor source code and
  license details are at <https://gitlab.torproject.org/tpo/core/tor>.
- OpenSSL (libssl/libcrypto): Apache License 2.0
  (<https://www.openssl.org/source/license.html>).
- libevent: 3-clause BSD license
  (<https://libevent.org/LICENSE.txt>).

These components are used unmodified, except that only the files listed above
are packaged into a smaller gzip archive.
