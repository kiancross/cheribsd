PROG=	cheribsdtest-scb-page
MAN=

# A fixed address, higher than that of cheribsdtest, for
# colocation_exec_scb_page.  Static, because rtld does not load a program at a
# fixed address.
NO_SHARED=	yes
MK_PIE=	no
LDFLAGS+=	-Wl,--image-base=0x10000000

.include <bsd.prog.mk>
