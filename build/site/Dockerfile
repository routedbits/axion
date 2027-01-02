# Makes the manual a website. There is no package of mdBook, so its program is
# locked here: https://github.com/rust-lang/mdBook/releases
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ADD --checksum=sha256:5222beabd3e37dc5be0d18ff99b79058469354db5c220153a1b92db5ba12be89 \
	https://github.com/rust-lang/mdBook/releases/download/v0.5.4/mdbook-v0.5.4-x86_64-unknown-linux-musl.tar.gz /tmp/mdbook.tar.gz
RUN tar -C /usr/local/bin -xzf /tmp/mdbook.tar.gz mdbook && rm /tmp/mdbook.tar.gz
# Typefaces, under the SIL Open Font License. Their characters are made to be told apart, which
# helps with addresses: 0 and O, 1, l and I. https://www.npmjs.com/org/fontsource-variable
ADD --checksum=sha256:888065d13abb11af98bbcd2d13fefb222e6b8ac5c05e6a382933f70221cf73b5 \
	https://registry.npmjs.org/@fontsource-variable/atkinson-hyperlegible-next/-/atkinson-hyperlegible-next-6.0.1.tgz /tmp/next.tgz
ADD --checksum=sha256:8329555565f2d875eb0d180ed90b484808d934bb60e76750eb366d4ae8c8ed03 \
	https://registry.npmjs.org/@fontsource-variable/atkinson-hyperlegible-mono/-/atkinson-hyperlegible-mono-6.0.1.tgz /tmp/mono.tgz
RUN mkdir /typefaces && cd /typefaces && \
	for f in next mono; do \
		tar -xzf /tmp/$f.tgz -C /tmp && \
		cp /tmp/package/LICENSE LICENSE-$f.txt && \
		for s in normal italic; do cp /tmp/package/files/atkinson-hyperlegible-$f-latin-wght-$s.woff2 $f-$s.woff2; done && \
		rm -r /tmp/package /tmp/$f.tgz || exit 1; \
	done && rm mono-italic.woff2
