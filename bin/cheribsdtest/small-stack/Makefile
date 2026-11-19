PROG=	cheribsdtest-small-stack
MAN=

# A 1 MiB stack, far smaller than the default 1 GiB, for
# colocation_coexecve_small_stack.
LDFLAGS+=	-Wl,-z,stack-size=1048576

.include <bsd.prog.mk>
