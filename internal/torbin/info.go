package torbin

// Embedded Tor runtime metadata.
//
// The embedded files are extracted from the official Tor Expert Bundle for
// Linux x86_64 (Tor Browser 16.0.4), containing the tor binary and the
// libevent/OpenSSL shared libraries it links against.
const (
	// Version is the tor binary version reported by "tor --version".
	Version = "0.4.9.18"
	// BundleVersion is the Tor Browser release that shipped the expert bundle.
	BundleVersion = "16.0.4"
	// BundleFilename is the official artifact the embedded files came from.
	BundleFilename = "tor-expert-bundle-linux-x86_64-16.0.4.tar.gz"
	// BundleSHA256 is the published SHA-256 checksum of BundleFilename.
	BundleSHA256 = "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7"
	// ArchiveSHA256 is the checksum of the minimal archive embedded in the
	// binary (only tor plus the shared libraries it loads from its directory).
	ArchiveSHA256 = "6b335d77f377f9751506f89c7e00d75d955ac87ff1ce996894c5d73eb02cba7c"
)
