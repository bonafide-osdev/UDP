//              ---- udp.c ----
// this source code (making up part of libudp (the user-space library for UDP))
// is copyright 2008 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// Programs' UDP ports. net has them, and this asks it (see net/udp.h)

#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "net/udp.h"
#include "net/ping.h"
#include "turns.h"

static cap_id net_cap = { CAP_ALL };

// Any of the messages
static union {
	net_udp_ask ask;
	net_udp_data data;
	net_ping_ask ping;
	net_device_set set;
	u8 space[sizeof(net_udp_data) + NET_UDP_MAX];
} m;

#define PATIENCE 1000 // how long net can take to answer (in 100ths of a second)

static u32 status; // what net said about the last one (0: it didn't)

// Send what's in m to net. If it's something that net answers, wait for that (which can take
// it this long, as well as PATIENCE). false: it didn't work
static bool talk(u32 type, size_t size, u32 wait){
	static u32 last_uid = 0;
	status = 0;
	if(net_cap.id == CAP_ALL){
		net_cap = auth_get_service("net");
	}
	if(net_cap.id == 0 || net_cap.id == CAP_ALL){
		net_cap.id = CAP_ALL; // (try again next time)
		return false;
	}
	const u32 uid = ++last_uid;
	m.ask.header = (net_packet){ type, size - sizeof(net_packet) };
	m.ask.uid = uid; // (it's in the same place in all of them)
	if(!ipc_reply(net_cap, &m, size, NULL, 0)){
		return false;
	}
	if(type == NET_UDP_CLOSE){
		return true;
	}
	u64 start, now;
	get_time(&start);
	do{
		cap_id from = net_cap;
		const size_t got = ipc_recv(&from, &m, sizeof(m), NULL, 0, true);
		if(got >= sizeof(m.data) && m.data.header.type == type && m.data.uid == uid
		   && m.data.length == got - sizeof(m.data)){
			status = m.data.status;
			return status == net_udp_ok;
		}
		if(got == 0){
			yield(); // (NPM's doesn't wait, and MM's doesn't if net is gone)
		}
		get_time(&now);
	}while(now - start < (u64)wait + PATIENCE);
	return false;
}

static bool ask(u32 type, u16 port, u32 wait){
	m.ask.port = port;
	m.ask.wait = wait;
	return talk(type, sizeof(m.ask), wait);
}

u16 udp_open(u16 port){
	return ask(NET_UDP_OPEN, port, 0) ? m.data.port : 0;
}

void udp_close(u16 port){
	ask(NET_UDP_CLOSE, port, 0);
}

bool udp_send(u16 port, u32 their_ip, u16 their_port, const void *data, size_t length){
	if(length > NET_UDP_MAX){
		return false;
	}
	m.data = (net_udp_data){ .port = port, .their_ip = their_ip, .their_port = their_port, .length = length };
	memcpy(m.data.data, data, length);
	return talk(NET_UDP_SEND, sizeof(m.data) + length, 0);
}

int udp_recv(u16 port, void *to, size_t max, u32 wait, u32 *their_ip, u16 *their_port){
	if(!ask(NET_UDP_RECV, port, wait) && status != net_udp_refused){
		return -1;
	}
	const size_t length = (m.data.length < max) ? m.data.length : max;
	memcpy(to, m.data.data, length);
	if(their_ip != NULL){
		*their_ip = m.data.their_ip;
	}
	if(their_port != NULL){
		*their_port = m.data.their_port;
	}
	return (status == net_udp_refused) ? -2 : (int)length;
}

int udp_peek(u16 port, u32 *their_ip, u16 *their_port){
	if(!ask(NET_UDP_PEEK, port, 0) && status != net_udp_refused){
		return -1;
	}
	*their_ip = m.data.their_ip;
	*their_port = m.data.their_port;
	return (status == net_udp_refused) ? -2 : 0;
}

bool net_device(u32 which, net_device_info *info){
	m.ask.port = which;
	m.ask.wait = 0;
	if(!talk(NET_DEVICE_INFO, sizeof(m.ask), 0) || m.data.length != sizeof(*info)){
		return false;
	}
	memcpy(info, m.data.data, sizeof(*info));
	return true;
}

int net_device_change(u32 which, const net_device_set *set){
	lock_udp();
	m.set = *set;
	m.set.which = which;
	talk(NET_DEVICE_SET, sizeof(m.set), 0);
	const int result = (status == 0) ? net_udp_error : (int)status;
	unlock_udp();
	return result;
}

bool udp_address(const char *text, u32 *ip){
	u32 all = 0;
	for(int i = 0; i < 4; i++){
		u32 part = 0;
		const char *start = text;
		while(*text >= '0' && *text <= '9' && text - start < 3){
			part = part * 10 + (*text++ - '0');
		}
		if(text == start || part > 255 || *text != (i < 3 ? '.' : '\0')){
			return false;
		}
		text++;
		all = (all << 8) | part;
	}
	*ip = all;
	return true;
}

int net_ping(u32 ip, u32 size, u32 wait, net_ping_answer *answer){
	lock_udp();
	m.ping.ip = ip;
	m.ping.size = size;
	m.ping.wait = wait;
	talk(NET_PING, sizeof(m.ping), wait);
	const int result = (status == 0) ? net_udp_error : (int)status;
	if(status != 0 && m.data.length == sizeof(*answer)){
		memcpy(answer, m.data.data, sizeof(*answer));
	}
	unlock_udp();
	return result;
}
