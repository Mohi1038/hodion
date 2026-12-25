FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04

RUN git clone --depth 1 https://github.com/Mohi1038/hodion.git $SRC/hodion
WORKDIR $SRC/hodion
COPY build.sh $SRC/
