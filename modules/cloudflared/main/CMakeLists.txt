idf_component_register(
    SRCS "../src/job.c" "../src/device.c" "../src/tunnel.c" "../src/h2.c"
         "../src/hpack.c" "../src/http1.c" "../src/capnp.c" "../src/rpc.c"
         "../src/util.c" "../src/compat.c"
    INCLUDE_DIRS "../src"
)
