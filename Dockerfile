FROM registry.scontain.com/sconecuratedimages/crosscompilers:ubuntu-scone5.8

ADD Docker /root
WORKDIR /root

ENV CC /opt/scone/cross-compiler/x86_64-linux-musl/bin/x86_64-linux-musl-gcc
ENV CXX /opt/scone/cross-compiler/x86_64-linux-musl/bin/x86_64-linux-musl-g++

RUN apt update && apt install git build-essential cmake -y
# gflags v2.3.0 and snappy at 6281a07 (main in April 2026): the versions the
# evaluation's image was built with, pinned so that rebuilds match it.
RUN git clone https://github.com/gflags/gflags.git && cd gflags && git checkout 33bb3461e10864b5406353d3a1fb7ff34c2314b8 && mkdir build && cd build && cmake -DCMAKE_INSTALL_PREFIX=/opt/scone/cross-compiler/x86_64-linux-musl .. && make install
RUN git clone https://github.com/google/snappy.git && cd snappy && git checkout 6281a07b7e08629884ec93a89fea6e05c62e599c && mkdir build && cd build && cmake -DSNAPPY_BUILD_TESTS=OFF -DSNAPPY_BUILD_BENCHMARKS=OFF \
	-DCMAKE_INSTALL_PREFIX=/opt/scone/cross-compiler/x86_64-linux-musl .. && make install

RUN git clone -b OpenSSL_1_1_1i https://github.com/openssl/openssl.git
RUN ./setup.sh
