#!/usr/bin/env python3
"""Rewrites proot's enter.c for Android 5 (API 21):
1. maybe_fake_siocgifname's libc calls (if_indextoname/if_nameindex/getifaddrs,
   NDK API 24+) become an SIOCGIFCONF + SIOCGIFINDEX enumeration.
2. The netlink emulation's getifaddrs/freeifaddrs (bionic API 24+) get a
   SIOCGIFCONF-based implementation; enter.c keeps calling the same names."""
import re
import sys

NEW = r'''
static bool maybe_fake_siocgifname(Tracee *tracee, word_t arg)
{
	char name[IFNAMSIZ] = { 0 };
	int ifindex;
	int sock;
	struct ifconf conf;
	size_t i;

	if (arg == 0)
		return false;
	if (read_data(tracee, &ifindex, arg + IFNAMSIZ, sizeof(ifindex)) < 0)
		return false;
	if (ifindex <= 0)
		return false;

	/* Android 5 bionic has no if_indextoname(3)/getifaddrs(3) (NDK API 24+);
	 * enumerate names with SIOCGIFCONF and match each against SIOCGIFINDEX,
	 * which the kernel still allows. */
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
		return false;
	memset(&conf, 0, sizeof(conf));
	conf.ifc_len = 128 * sizeof(struct ifreq);
	conf.ifc_buf = malloc(conf.ifc_len);
	if (conf.ifc_buf == NULL) {
		close(sock);
		return false;
	}
	if (ioctl(sock, SIOCGIFCONF, &conf) < 0) {
		free(conf.ifc_buf);
		close(sock);
		return false;
	}
	{
		struct ifreq *reqs = (struct ifreq *) conf.ifc_buf;
		for (i = 0; i < (size_t) (conf.ifc_len / sizeof(struct ifreq)); i++) {
			struct ifreq req;
			memset(&req, 0, sizeof(req));
			memcpy(req.ifr_name, reqs[i].ifr_name, IFNAMSIZ);
			if (ioctl(sock, SIOCGIFINDEX, &req) == 0 && req.ifr_ifindex == ifindex) {
				memcpy(name, reqs[i].ifr_name, IFNAMSIZ - 1);
				break;
			}
		}
	}
	free(conf.ifc_buf);
	close(sock);
	if (!name[0] && ifindex == 1)
		strcpy(name, "lo");
	if (!name[0])
		return false;

	return write_data(tracee, arg, name, IFNAMSIZ) >= 0;
}
'''

A21_GIA = r'''
/* Android 5 (API 21) bionic has no getifaddrs(3) (NDK API 24+): enumerate the
 * host's IPv4 interfaces with SIOCGIFCONF instead, plus per-interface flags and
 * netmask from SIOCGIFFLAGS / SIOCGIFNETMASK. The netlink emulation below reads
 * the chain like real getifaddrs output. */
static void a21_freeifaddrs(struct ifaddrs *head)
{
	while (head != NULL) {
		struct ifaddrs *next = head->ifa_next;
		free(head->ifa_name);
		free(head->ifa_addr);
		free(head->ifa_netmask);
		free(head);
		head = next;
	}
}

static int a21_getifaddrs(struct ifaddrs **out)
{
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifconf conf;
	struct ifaddrs *head = NULL, **tail = &head;
	size_t i;

	*out = NULL;
	if (sock < 0)
		return -1;
	memset(&conf, 0, sizeof(conf));
	conf.ifc_len = 128 * sizeof(struct ifreq);
	conf.ifc_buf = malloc(conf.ifc_len);
	if (conf.ifc_buf == NULL) {
		close(sock);
		errno = ENOMEM;
		return -1;
	}
	if (ioctl(sock, SIOCGIFCONF, &conf) < 0) {
		int saved = errno;
		free(conf.ifc_buf);
		close(sock);
		errno = saved;
		return -1;
	}

	{
		struct ifreq *reqs = (struct ifreq *) conf.ifc_buf;
		size_t count = (size_t) (conf.ifc_len / sizeof(struct ifreq));
		for (i = 0; i < count; i++) {
			struct ifreq req;
			struct ifaddrs *node;
			struct sockaddr_in *mask;
			size_t dup;

			/* SIOCGIFCONF lists one entry per address; keep the first per name. */
			for (dup = 0; dup < i; dup++)
				if (strncmp(reqs[dup].ifr_name, reqs[i].ifr_name, IFNAMSIZ) == 0)
					break;
			if (dup < i)
				continue;

			node = calloc(1, sizeof(struct ifaddrs));
			node->ifa_name = strndup(reqs[i].ifr_name, IFNAMSIZ - 1);
			node->ifa_addr = malloc(sizeof(struct sockaddr_in));
			node->ifa_netmask = malloc(sizeof(struct sockaddr_in));

			memcpy(&req, &reqs[i], sizeof(req));
			if (ioctl(sock, SIOCGIFFLAGS, &req) == 0)
				node->ifa_flags = (unsigned int) req.ifr_flags;
			memcpy(node->ifa_addr, &reqs[i].ifr_addr, sizeof(struct sockaddr_in));
			((struct sockaddr_in *) node->ifa_addr)->sin_family = AF_INET;
			memcpy(&req, &reqs[i], sizeof(req));
			if (ioctl(sock, SIOCGIFNETMASK, &req) == 0) {
				mask = (struct sockaddr_in *) node->ifa_netmask;
				mask->sin_family = AF_INET;
				mask->sin_addr = ((struct sockaddr_in *) &req.ifr_netmask)->sin_addr;
			}

			*tail = node;
			tail = &node->ifa_next;
		}
	}
	free(conf.ifc_buf);
	close(sock);
	if (head == NULL)
		errno = ENOENT;
	*out = head;
	return head == NULL ? -1 : 0;
}

#define getifaddrs(out) a21_getifaddrs(out)
#define freeifaddrs(head) a21_freeifaddrs(head)
'''

path = sys.argv[1]
text = open(path).read()

# 1. the SIOCGIFNAME faker
pat = re.compile(
    r'static bool maybe_fake_siocgifname\(Tracee \*tracee, word_t arg\)\n\{.*?\n\}\n',
    re.DOTALL,
)
new_text, n = pat.subn(NEW.lstrip('\n'), text, count=1)
if n != 1:
    print(f"fix_proot_api21: maybe_fake_siocgifname not found in {path}", file=sys.stderr)
    sys.exit(1)

# 2. the getifaddrs replacement, right after the last #include line
last_include = max(m.end() for m in re.finditer(r'#include[^\n]*\n', new_text))
new_text = new_text[:last_include] + A21_GIA.lstrip('\n') + new_text[last_include:]

open(path, 'w').write(new_text)
print(f"fix_proot_api21: rewrote enter.c for API 21 ({path})")
