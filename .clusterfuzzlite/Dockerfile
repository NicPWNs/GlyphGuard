# ClusterFuzzLite build image for GlyphGuard's Atheris fuzz targets (see tests/fuzz/).
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:f0a6fbb1425d5b59cbcbb8ac3e0413e072d6a6a320bd81c5233fd2c79287aa8b
COPY . $SRC/glyphguard
WORKDIR $SRC/glyphguard
COPY .clusterfuzzlite/build.sh $SRC/
