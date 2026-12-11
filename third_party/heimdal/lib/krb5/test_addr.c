/*
 * Copyright (c) 2005 Kungliga Tekniska Högskolan
 * (Royal Institute of Technology, Stockholm, Sweden).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * 3. Neither the name of KTH nor the names of its contributors may be
 *    used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY KTH AND ITS CONTRIBUTORS ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL KTH OR ITS CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE. */

#include "krb5_locl.h"
#include <err.h>

static void
truncated_addr(krb5_context context, const char *addr,
	       size_t truncate_len, size_t outlen)
{
    krb5_addresses addresses;
    krb5_error_code ret;
    char *buf;
    size_t len;

    buf = ecalloc(1, outlen + 1);

    ret = krb5_parse_address(context, addr, &addresses);
    if (ret)
	krb5_err(context, 1, ret, "krb5_parse_address");

    if (addresses.len != 1)
	krb5_err(context, 1, ret, "addresses should be one");

    krb5_print_address(&addresses.val[0], buf, truncate_len, &len);

#if 0
    printf("addr %s (%d/%d) should be %d\n", buf, (int)len, (int)strlen(buf), (int)outlen);
#endif

    if (truncate_len > strlen(buf) + 1)
	krb5_err(context, 1, ret, "%s truncate_len %d larger then strlen %d source %s",
		 buf, (int)truncate_len, (int)strlen(buf), addr);

    if (outlen != len)
	krb5_err(context, 1, ret, "%s: outlen %d != len %d",
		 buf, (int)outlen, (int)strlen(buf));

    krb5_print_address(&addresses.val[0], buf, outlen + 1, &len);

#if 0
    printf("addr %s (%d/%d)\n", buf, (int)len, (int)strlen(buf));
#endif

    if (len != outlen)
	abort();
    if (strlen(buf) != len)
	abort();

    krb5_free_addresses(context, &addresses);
    free(buf);
}

static void
check_truncation(krb5_context context, const char *addr)
{
    int i, len = strlen(addr);

    truncated_addr(context, addr, len, len);

    for (i = 0; i < len; i++)
	truncated_addr(context, addr, i, len);
}

/*
 * The RANGE: address syntax and its internal address type (-100) have been
 * removed.  Make sure that RANGE: strings no longer parse.
 */
static void
check_no_range(krb5_context context, const char *addr)
{
    krb5_addresses addresses;

    if (_krb5_parse_address_no_lookup(context, addr, &addresses) == 0)
	krb5_errx(context, 1, "%s should not parse", addr);
}

/*
 * Addresses of type -100 (formerly the internal RANGE: type) arriving off
 * the wire used to have their contents interpreted as a C structure with
 * pointers.  Make sure they're now treated as opaque octet strings.
 */
static void
check_opaque_type(krb5_context context, int addr_type, size_t datalen,
		  int known_type)
{
    krb5_address a, b, c;
    krb5_error_code ret;
    char buf[64];
    size_t len;

    memset(&a, 0, sizeof(a));
    memset(&c, 0, sizeof(c));
    a.addr_type = addr_type;
    if (krb5_data_alloc(&a.address, datalen))
	krb5_errx(context, 1, "out of memory");
    memset(a.address.data, 0x41, datalen);
    b = a;

    ret = krb5_print_address(&a, buf, sizeof(buf), &len);
    if (ret == 0 && strncmp(buf, "TYPE_", sizeof("TYPE_") - 1) != 0)
	krb5_errx(context, 1, "type %d printed as %s", addr_type, buf);
    /*
     * Unknown address types never compare equal (krb5_address_order() returns
     * KRB5_PROG_ATYPE_NOSUPP); we only care that comparing doesn't crash.
     */
    if (krb5_address_compare(context, &a, &b) != known_type)
	krb5_errx(context, 1, "type %d address compared %sequal to itself",
		  addr_type, known_type ? "un" : "");
    ret = krb5_copy_address(context, &a, &c);
    if (ret)
	krb5_err(context, 1, ret, "krb5_copy_address");
    if (krb5_address_compare(context, &a, &c) != known_type)
	krb5_errx(context, 1, "type %d address compared wrongly to its copy",
		  addr_type);
    krb5_free_address(context, &c);
    krb5_free_address(context, &a);
}

/*
 * ADDRPORT addresses (used in KRB-CRED s-address/r-address) must still
 * compare correctly even though the type no longer has a print method.
 */
static void
check_addrport(krb5_context context)
{
    krb5_addresses addrs;
    krb5_address *ap1, *ap2, *ap3;
    krb5_error_code ret;
    char buf[128];
    size_t len;

    ret = _krb5_parse_address_no_lookup(context, "IPv4:127.0.0.1", &addrs);
    if (ret || addrs.len != 1)
	krb5_errx(context, 1, "could not parse IPv4:127.0.0.1");

    if ((ret = krb5_make_addrport(context, &ap1, &addrs.val[0], 88)) ||
	(ret = krb5_make_addrport(context, &ap2, &addrs.val[0], 88)) ||
	(ret = krb5_make_addrport(context, &ap3, &addrs.val[0], 89)))
	krb5_err(context, 1, ret, "krb5_make_addrport");

    if (!krb5_address_compare(context, ap1, ap2))
	krb5_errx(context, 1, "identical ADDRPORT addresses don't compare equal");
    if (krb5_address_compare(context, ap1, ap3))
	krb5_errx(context, 1, "ADDRPORT addresses with different ports compare equal");

    ret = krb5_print_address(ap1, buf, sizeof(buf), &len);
    if (ret)
	krb5_err(context, 1, ret, "krb5_print_address(ADDRPORT)");
    if (strncmp(buf, "TYPE_256:", sizeof("TYPE_256:") - 1) != 0)
	krb5_errx(context, 1, "ADDRPORT printed as %s", buf);

    krb5_free_address(context, ap1);
    krb5_free_address(context, ap2);
    krb5_free_address(context, ap3);
    free(ap1);
    free(ap2);
    free(ap3);
    krb5_free_addresses(context, &addrs);
}

#ifdef _MSC_VER

/* For the truncation tests, calling strcpy_s() or strcat_s() with a
   size of 0 results in the invalid parameter handler being invoked.
   For the debug version, the runtime also throws an assert. */

static void
inv_param_handler(const wchar_t* expression,
		  const wchar_t* function,
		  const wchar_t* file,
		  unsigned int line,
		  uintptr_t pReserved)
{
    printf("Invalid parameter handler invoked for: %S in %S(%d) [%S]\n",
	   function, file, line, expression);
}

static _invalid_parameter_handler _inv_old = NULL;

#define SET_INVALID_PARAM_HANDLER _inv_old = _set_invalid_parameter_handler(inv_param_handler)

#else

#define SET_INVALID_PARAM_HANDLER ((void) 0)

#endif

int
main(int argc, char **argv)
{
    krb5_context context;
    krb5_error_code ret;

    SET_INVALID_PARAM_HANDLER;

    setprogname(argv[0]);

    ret = krb5_init_context(&context);
    if (ret)
	errx (1, "krb5_init_context failed: %d", ret);

    check_truncation(context, "IPv4:127.0.0.0");
#ifdef HAVE_IPV6
    check_truncation(context, "IPv6:::");
    check_truncation(context, "IPv6:::1");
    check_truncation(context, "IPv6:2001:db8:1:2:3:4:1428:7ab");
    check_truncation(context, "IPv6:fe80::209:0:0:0");
    check_truncation(context, "IPv6:fe80::ffff:ffff:ffff:ffff");
#endif

    check_no_range(context, "RANGE:127.0.0.0/8");
    check_no_range(context, "RANGE:IPv4:127.0.0.0-IPv4:127.0.0.255");
#ifdef HAVE_IPV6
    check_no_range(context, "RANGE:IPv6:fe80::-IPv6:fe80::ffff:ffff:ffff:ffff");
#endif

    /* Short, struct-sized, and long contents for the old RANGE: type */
    check_opaque_type(context, -100, 1, 0);
    check_opaque_type(context, -100, 48, 0);
    check_opaque_type(context, -100, 200, 0);
    /* Short and malformed ADDRPORT contents */
    check_opaque_type(context, KRB5_ADDRESS_ADDRPORT, 1, 1);
    check_opaque_type(context, KRB5_ADDRESS_ADDRPORT, 16, 1);

    check_addrport(context);

    krb5_free_context(context);

    return 0;
}
