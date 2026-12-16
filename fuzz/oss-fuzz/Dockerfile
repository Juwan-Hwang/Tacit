# OSS-Fuzz project definition (copy fuzz/oss-fuzz/* to projects/tacit/ in google/oss-fuzz).
FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libdbus-1-dev protobuf-compiler
RUN git clone --depth 1 https://github.com/Juwan-Hwang/Tacit tacit
WORKDIR $SRC/tacit
COPY build.sh $SRC/
