#ifndef _HEADER_UDP_
#define _HEADER_UDP_

// ALL ports / IP addresses should be passed in NETWORK order

#define UDP_USER_MESSAGE (0x55445010)
#define UDP_USER_REPLY (0x55445020)

typedef struct udp_header_s
{
	unsigned short source_port;
	unsigned short dest_port;
	unsigned short length;
	unsigned short checksum;
} udp_header_t;

typedef struct udp_user_send_s
{
	int IPC_type; // (UDP_USER_MESSAGE + 1)
	unsigned long source_addr; // 0 for any
	unsigned long dest_addr; // compulsary, not 0
	unsigned short source_port; // 0 if none
	unsigned short dest_port; // compulsary, not 0
	unsigned long data_length;
	char data[];
} udp_user_send_t;

typedef struct udp_user_recieve_s
{
	int IPC_type; // (UDP_USER_MESSAGE + 2)
	unsigned long addr; // 0 for any
	unsigned short port; // compulsary, must open port first
} udp_user_recieve_t;

typedef struct udp_user_recieve_reply_s
{
	int IPC_reply_type; // (UDP_USER_REPLY + 2)
	unsigned long source_addr;
	unsigned long dest_addr;
	unsigned short source_port; // 0 if none
	unsigned short dest_port;
	unsigned long data_length;
	char data[];
} udp_user_recieve_reply_t;

typedef struct udp_user_open_port_s
{
	int IPC_type; // (UDP_USER_MESSAGE + 3)
	unsigned long addr; // 0 for any
	unsigned short port; // compulsary
} udp_user_open_port_t;

typedef struct udp_user_open_port_reply_s
{
	int IPC_reply_type; // (UDP_USER_REPLY + 3)
	unsigned long addr; // 0 for any
	unsigned short port;
	int success; // 1 for success, 0 for fail
} udp_user_open_port_reply_t;

#endif // ndef _HEADER_UDP_
