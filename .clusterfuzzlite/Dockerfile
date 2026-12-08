# ClusterFuzzLite build image for GlyphGuard's Atheris fuzz targets (see tests/fuzz/).
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:14e5e4959046013b03dd824d214812310842f5850604970781c59c7bdcb4082a
COPY . $SRC/glyphguard
WORKDIR $SRC/glyphguard
COPY .clusterfuzzlite/build.sh $SRC/
