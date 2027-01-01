# Makes the manual a website. There is no package of mdBook, so its program is
# locked here: https://github.com/rust-lang/mdBook/releases
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ADD --checksum=sha256:5222beabd3e37dc5be0d18ff99b79058469354db5c220153a1b92db5ba12be89 \
	https://github.com/rust-lang/mdBook/releases/download/v0.5.4/mdbook-v0.5.4-x86_64-unknown-linux-musl.tar.gz /tmp/mdbook.tar.gz
RUN tar -C /usr/local/bin -xzf /tmp/mdbook.tar.gz mdbook && rm /tmp/mdbook.tar.gz
