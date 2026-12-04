// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "criu-plugin.h"

#define MAP_OPTION "--inet-remap.map"

struct mapping {
	struct in6_addr from;
	struct in6_addr to;
};

static struct mapping *mappings;
static size_t nr_mappings;

/* A single key covers IPv4 sockets and IPv4-mapped IPv6 sockets. */
static struct in6_addr mapped_v4(const void *addr)
{
	struct in6_addr key = IN6ADDR_ANY_INIT;

	key.s6_addr[10] = key.s6_addr[11] = 0xff;
	memcpy(&key.s6_addr[12], addr, sizeof(struct in_addr));
	return key;
}

static bool parse_address(const char *text, struct in6_addr *addr)
{
	struct in_addr v4;

	if (inet_pton(AF_INET, text, &v4) == 1)
		*addr = mapped_v4(&v4);
	else if (inet_pton(AF_INET6, text, addr) != 1)
		return false;

	if (IN6_IS_ADDR_V4MAPPED(addr))
		return memcmp(&addr->s6_addr[12], &in6addr_any, sizeof(v4)) != 0;
	return !IN6_IS_ADDR_UNSPECIFIED(addr);
}

static int parse_mapping(const char *value, struct mapping *map)
{
	char from[INET6_ADDRSTRLEN];
	const char *comma = strchr(value, ',');

	if (!comma || comma - value >= sizeof(from))
		return -EINVAL;
	memcpy(from, value, comma - value);
	from[comma - value] = 0;
	if (!parse_address(from, &map->from) || !parse_address(comma + 1, &map->to) ||
	    IN6_IS_ADDR_V4MAPPED(&map->from) != IN6_IS_ADDR_V4MAPPED(&map->to))
		return -EINVAL;
	return 0;
}

static int compare_from(const void *left, const void *right)
{
	const struct mapping *a = left, *b = right;

	return memcmp(&a->from, &b->from, sizeof(a->from));
}

static void remap_exit(int stage, int ret)
{
	free(mappings);
	mappings = NULL;
	nr_mappings = 0;
}

static int remap_init(int stage)
{
	int argc, i, ret;
	char **argv;
	size_t j;

	if (stage != CR_PLUGIN_STAGE__RESTORE)
		return 0;
	ret = criu_plugin_get_options(&argc, &argv);
	if (ret)
		return ret;
	for (i = 1; i < argc; i++) {
		const char *value = argv[i];
		size_t len = sizeof(MAP_OPTION) - 1;

		if (strncmp(value, MAP_OPTION, len) || (value[len] && value[len] != '='))
			continue;
		if (!mappings) {
			mappings = calloc(argc - 1, sizeof(*mappings));
			if (!mappings)
				return -ENOMEM;
		}
		if (!value[len] || parse_mapping(value + len + 1, &mappings[nr_mappings])) {
			fprintf(stderr, "inet-remap: invalid mapping '%s' (expected OLD,NEW in one address family)\n",
				value);
			goto err;
		}
		nr_mappings++;
	}
	if (!nr_mappings)
		return 0;
	qsort(mappings, nr_mappings, sizeof(*mappings), compare_from);
	for (j = 1; j < nr_mappings; j++) {
		if (!compare_from(&mappings[j - 1], &mappings[j]) &&
		    !IN6_ARE_ADDR_EQUAL(&mappings[j - 1].to, &mappings[j].to)) {
			fprintf(stderr, "inet-remap: conflicting destinations for the same source address\n");
			goto err;
		}
	}
	return 0;
err:
	remap_exit(stage, -EINVAL);
	return -EINVAL;
}

static bool remap_address(uint32_t family, uint32_t *addr)
{
	struct mapping key, *found;

	if (family == AF_INET)
		key.from = mapped_v4(addr);
	else
		memcpy(&key.from, addr, sizeof(key.from));
	found = bsearch(&key, mappings, nr_mappings, sizeof(*mappings), compare_from);
	if (!found || IN6_ARE_ADDR_EQUAL(&found->from, &found->to))
		return false;
	if (family == AF_INET)
		memcpy(addr, &found->to.s6_addr[12], sizeof(struct in_addr));
	else
		memcpy(addr, &found->to, sizeof(found->to));
	return true;
}

static int remap_inetsk(uint32_t family, uint32_t state, uint32_t *src, uint32_t *dst)
{
	bool changed;

	if (!nr_mappings || (family != AF_INET && family != AF_INET6))
		return -ENOTSUP;
	changed = remap_address(family, src);
	changed |= remap_address(family, dst);
	return changed ? 0 : -ENOTSUP;
}

CR_PLUGIN_REGISTER("inet-remap", remap_init, remap_exit)
CR_PLUGIN_REGISTER_HOOK(CR_PLUGIN_HOOK__UPDATE_INETSK, remap_inetsk)
