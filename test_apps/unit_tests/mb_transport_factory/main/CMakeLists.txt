set(srcs "test_app_main.c"
            "test_mb_transport_factory.c"
            "test_custom_transport.c"
)

# In order for the cases defined by `TEST_CASE` to be linked into the final elf,
idf_component_register(SRCS ${srcs}
                        REQUIRES test_common test_utils unity)
