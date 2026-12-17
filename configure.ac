# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
#
# Writes config.mk, which the Makefile includes. apxs does the building and
# decides where the module is installed, so --prefix and the like have no effect.

AC_PREREQ([2.71])
AC_INIT([mod_tls_ja4], [0.1.0], [airween@digitalwave.hu])
AC_CONFIG_SRCDIR([mod_tls_ja4.c])
AC_CONFIG_FILES([config.mk])

AS_IF([test "x$srcdir" != x.],
  [AC_MSG_ERROR([run configure in the source directory])])

AC_ARG_WITH([apxs],
  [AS_HELP_STRING([--with-apxs=PATH], [apxs of the httpd to build for])],
  [APXS=$withval])
AS_IF([test "x$APXS" = xyes || test "x$APXS" = xno],
  [AC_MSG_ERROR([--with-apxs needs the path of apxs])])
AC_ARG_VAR([APXS], [apxs of the httpd to build for, like --with-apxs])
# AC_PATH_PROGS would ignore a relative path and search PATH instead, and so
# build for the wrong httpd.
AS_CASE([$APXS],
  ['' | /*], [],
  [*/*], [APXS=`pwd`/$APXS],
  [apxs_name=$APXS
   APXS=`command -v "$apxs_name"`
   AS_IF([test "x$APXS" = x], [AC_MSG_ERROR([$apxs_name not found in PATH])])])
AC_PATH_PROGS([APXS], [apxs apxs2], [], [$PATH:/usr/sbin:/usr/local/apache2/bin])
AS_IF([test "x$APXS" = x],
  [AC_MSG_ERROR([apxs not found; install apache2-dev or httpd-devel, or use --with-apxs])])
AC_MSG_CHECKING([whether apxs works])
MODDIR=`"$APXS" -q LIBEXECDIR 2>/dev/null`
AS_IF([test "x$MODDIR" = x],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([$APXS -q LIBEXECDIR failed])],
  [AC_MSG_RESULT([yes])])

# apxs compiles the module with httpd's compiler and flags. Use the same compiler
# for the checks, and do not let AC_PROG_CC add "-g -O2" to those flags.
: ${CC=`"$APXS" -q CC`}
: ${CFLAGS=}
AC_PROG_CC

# Only for the tests below; the Makefile gets the same flags from apxs.
saved_CPPFLAGS=$CPPFLAGS
saved_LIBS=$LIBS
CPPFLAGS="$CPPFLAGS `$APXS -q EXTRA_CPPFLAGS` -I`$APXS -q INCLUDEDIR`"
CPPFLAGS="$CPPFLAGS -I`$APXS -q APR_INCLUDEDIR` -I`$APXS -q APU_INCLUDEDIR`"

AC_MSG_CHECKING([for httpd 2.4.58 or later])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
/* httpd's headers define these as well, which would fail with -Werror. */
#undef PACKAGE_NAME
#undef PACKAGE_TARNAME
#undef PACKAGE_VERSION
#undef PACKAGE_STRING
#undef PACKAGE_BUGREPORT
#undef PACKAGE_URL
#include "httpd.h"
#include "ap_release.h"
#if AP_SERVER_MAJORVERSION_NUMBER * 1000000 \
    + AP_SERVER_MINORVERSION_NUMBER * 1000 \
    + AP_SERVER_PATCHLEVEL_NUMBER < 2004058
#error too old
#endif
]], [])], [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([httpd headers missing or too old; see config.log])])

AC_MSG_CHECKING([for mod_ssl.h])
AS_IF([test -f "`$APXS -q INCLUDEDIR`/mod_ssl.h"], [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([mod_ssl.h not found; was httpd built with mod_ssl?])])

LIBS="-lssl -lcrypto $LIBS"
AC_MSG_CHECKING([for OpenSSL 3.0 or later])
AC_LINK_IFELSE([AC_LANG_PROGRAM([[
#include <openssl/ssl.h>
#include <openssl/evp.h>
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error too old
#endif
]], [[SSL_CTX_free(0); EVP_MD_CTX_free(0);]])], [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([OpenSSL missing or too old; install libssl-dev or openssl-devel, or set CPPFLAGS and LDFLAGS])])

CPPFLAGS=$saved_CPPFLAGS
LIBS=$saved_LIBS

# Needed by the tests only.
AC_CHECK_PROGS([CLANG], [clang], [clang])
AC_CHECK_PROGS([PYTHON], [python3], [python3])

AC_OUTPUT

AC_MSG_NOTICE([apxs: $APXS])
AC_MSG_NOTICE([the module will be installed in $MODDIR])
