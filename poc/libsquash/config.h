/* config.h for MinGW/MSYS2 build */
#ifndef CONFIG_H
#define CONFIG_H

/* Compression support */
#define HAVE_ZLIB_H 1
#define HAVE_LZMA_H 1
#define HAVE_LZ4_H 1
#define HAVE_ZSTD_H 1
/* LZO support disabled */
/* #undef HAVE_LZO_LZO1X_H */

/* Platform */
#define HAVE_STRING_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STDINT_H 1
#define HAVE_FCNTL_H 1
#define HAVE_UNISTD_H 1
#define HAVE_GETOPT_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TYPES_H 1

/* fseeko/ftello */
#define HAVE_FSEEKO 1
#define HAVE_FTELLO 1

/* POSIX */
#define HAVE_PREAD 1
#define HAVE_PWRITE 1
#define HAVE_POSIX_FALLOCATE 1
#define HAVE_FDATASYNC 1

/* Not available on Windows */
/* #undef HAVE_ASM_BYTEORDER_H */
/* #undef HAVE_LINUX_TYPES_LE16 */
/* #undef HAVE_ATTR_XATTR_H */
/* #undef HAVE_SYS_MKDEV_H */
/* #undef HAVE_SYS_SYSMACROS_H */
/* #undef HAVE_DECL_FUSE_DAEMONIZE */

#endif
