wireshark_VERSION := 5.0.0
wireshark_URL     := https://www.wireshark.org/download/src/all-versions/wireshark-$(wireshark_VERSION).tar.xz
wireshark_SHA512  := 1ce06666fe41217375247eb8b281f8e5182731522a4b42f8117af53d22a7accd632a9a0dc592ce72922f94cc26c7ccf9934ea30cddd57080b30c6c578155f864
wireshark_BUILD   := cmake
wireshark_DEPS    := c-ares gcrypt glib libxml2 nghttp2
# only libwireshark (epan) is needed: no tools, no C plugins (not loadable in
# wasm; Lua plugins are separate), and static libraries
# (newer emscripten supports shared libraries, which would otherwise be the default)
wireshark_CONF    := \
	$(foreach t,wireshark tshark rawshark dumpcap text2pcap mergecap reordercap editcap \
		capinfos captype randpkt dftest dcerpcidl2wrs androiddump sshdump ciscodump \
		dpauxmon randpktdump wifidump etwdump sdjournal udpdump sharkd mmdbresolve,-DBUILD_$(t)=OFF) \
	-DFETCH_lua=ON \
	-DENABLE_CAP=OFF \
	-DBUILD_SHARED_LIBS=OFF \
	-DENABLE_PLUGINS=OFF
