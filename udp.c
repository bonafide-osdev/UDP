// An implementation of RFC 768 "User Datagram Protocol"
// udp.c


// All Rights Reserved (BFOS developement team)

// originally written Jan 11 2005, Robert 'random' Pepperell

#include "os.h"
#include "diag.h"
#include "string.h"
#include "malloc.h"

#include "net/byteorder.h"

#include "udp.h"
#include "ipv4.h"

#define BUFFER_SIZE (4096)

thread_num IPv4 = { INVALID_PID, INVALID_TID };

typedef struct list_undelivered_msg_s
{
	struct list_undelivered_msg_s* next;
	unsigned long source_addr;
	unsigned long dest_addr;
	unsigned short source_port;
	// destination port is obviously the one we are listening on :)
	int data_length;
	char data[];
} list_undelivered_msg_t;

typedef struct list_openports_s
{
	struct list_openports_s* next;
	list_undelivered_msg_t* undelivered;
	unsigned short port;
	unsigned long bind_addr; // if non-zero, only recieve packets addressed to this ip
	thread_num owner;
} list_openports_t;

list_openports_t* open_ports = NULL;

static void user_send( udp_user_send_t* buf, thread_num sender )
{
	// AUTH: should sends over udp be managed by auth? (perhaps only priveleged source ports (1 -> 1023 incl) ?)
	(void)sender; // for auth, later
	
	// forward directly to IPv4
	ip_user_sentpacket_t* msg = (ip_user_sentpacket_t*)malloc( sizeof(ip_user_sentpacket_t) + buf->data_length + sizeof(udp_header_t) );
	
	msg->IPC_type = IP_USER_MESSAGE + 1;
	msg->protocol = 17;
	msg->TOS = 0;
	msg->TTL = 255;
	msg->source_addr = buf->source_addr;
	msg->dest_addr = buf->dest_addr;
	msg->fragment_allowed = 0;
	msg->options_length = 0;
	msg->data_length = buf->data_length + sizeof(udp_header_t); // IPv4 takes it in host order
	
	udp_header_t* header = (udp_header_t*)(msg->data);
	header->source_port = buf->source_port; // already in network order
	header->dest_port = buf->dest_port;
	header->length = htons( sizeof(udp_header_t) + buf->data_length );
	header->checksum = 0; // zero checksum is ignored
	
	memcpy( &msg->data[8], buf->data, buf->data_length );
	
	send_ipc( IPv4, 0, msg, sizeof(ip_user_sentpacket_t) + buf->data_length + sizeof(udp_header_t), NULL, 0 );
	free( msg );
}

static void user_recieve( udp_user_recieve_t* buf, thread_num sender )
{
	// recieving on a port that has already been opened (probably no auth necessary)
	
	list_openports_t* list = open_ports;
	if( !list )
	{
		return;
	}
	while( 1 )
	{
		if( !list || (list->port > buf->port) )
		{
			return;
		}
		if( list->port == buf->port )
		{
			if( !buf->addr || list->bind_addr == buf->addr )
			{
				break;
			}
		}
		list = list->next;
	}
	
	list_undelivered_msg_t* undelivered = list->undelivered;
	if( undelivered == NULL )
	{
		udp_user_recieve_reply_t reply;
		
		reply.IPC_reply_type = UDP_USER_REPLY + 2;
		reply.source_addr = 0;
		reply.dest_addr = 0;
		reply.source_port = 0;
		reply.dest_port = 0;
		reply.data_length = 0;
		
		send_ipc( sender, 0, &reply, sizeof( reply ), NULL, 0 );
	}
	else
	{
		// the oldest message is at the end of the list
		list_undelivered_msg_t** link = &list->undelivered;
		while( undelivered->next )
		{
			link = &undelivered->next;
			undelivered = undelivered->next;
		}
		
		i_give_up();
		
		udp_user_recieve_reply_t* reply = (udp_user_recieve_reply_t*)malloc( sizeof( udp_user_recieve_reply_t ) + undelivered->data_length );
		
		reply->IPC_reply_type = UDP_USER_REPLY + 2;
		reply->source_addr = undelivered->source_addr;
		reply->dest_addr = undelivered->dest_addr;
		reply->source_port = undelivered->source_port;
		reply->dest_port = list->port;
		reply->data_length = undelivered->data_length;
		memcpy( reply->data, undelivered->data, undelivered->data_length );
		
		send_ipc( sender, 0, reply, sizeof( udp_user_recieve_reply_t ) + undelivered->data_length, NULL, 0 );
		free( reply );

		// it's delivered now
		*link = NULL;
		free( undelivered );
	}
}

static void user_open_port( udp_user_open_port_t* buf, thread_num sender )
{
	// AUTH: opening a priveleged port (1 -> 1023) is definitely auth business, other ports also?
	
	list_openports_t* newport = (list_openports_t*)malloc( sizeof(list_openports_t) );
	newport->undelivered = NULL;
	newport->port = buf->port;
	newport->bind_addr = buf->addr;
	newport->owner.pid = sender.pid;
	newport->owner.tid = INVALID_TID;
	
	if( open_ports == NULL )
	{
		open_ports = newport;
		newport->next = NULL;
	}
	else
	{
		list_openports_t* list = open_ports;
		if( newport->port < list->port )
		{
			newport->next = list;
			open_ports = newport;
		}
		else
		{
			while( list->next && list->next->port < newport->port )
			{
				list = list->next;
			}
			newport->next = list->next;
			list->next = newport;
		}
	}
	
	udp_user_open_port_reply_t reply = { UDP_USER_REPLY + 3, buf->addr, buf->port, 1 };
	send_ipc( sender, 0, &reply, sizeof( reply ), NULL, 0 );
}

static void ip_recieve( ip_user_recieve_packet_t* buf, thread_num sender )
{
	if( sender.pid != IPv4.pid )
	{
		return;
	}
	
	unsigned short dest_port = *(unsigned short*)&buf->data[2]; // network order, as the ports are kept
	
	list_openports_t* list = open_ports;
	if( !list )
	{
		return;
	}
	while( 1 )
	{
		if( !list || list->port > dest_port )
		{
			return;
		}
		if( list->port == dest_port )
		{
			if( !list->bind_addr || list->bind_addr == buf->dest_addr )
			{
				break;
			}
		}
		list = list->next;
	}
	
	udp_header_t* header = (udp_header_t*)buf->data;
	
	if( buf->data_length != ntohs( header->length ) )
	{
		return;
	}
	
	list_undelivered_msg_t* newmsg = (list_undelivered_msg_t*)malloc( sizeof(list_undelivered_msg_t) + ntohs( header->length ) - 8 );
	newmsg->next = list->undelivered;
	list->undelivered = newmsg;
	newmsg->source_addr = buf->source_addr;
	newmsg->dest_addr = buf->dest_addr;
	newmsg->source_port = header->source_port;
	newmsg->data_length = ntohs( header->length ) - 8;
	memcpy( newmsg->data, &buf->data[8], ntohs( header->length ) - 8 );
}

void entry( void )
{
	u32 code;
	set_ipc_name("NET-UDP");

	grab_console();
	print( "UDP started \n" );
	release_console();
	
	do {
		IPv4 = find_ipc_name("NET-IPv4");
		i_give_up();
	} while( IPv4.pid == INVALID_PID );
	
	grab_console();
	print( "UDP found IPv4 \n" );
	release_console();
	
	char* buf = (char *)malloc( BUFFER_SIZE );
	
	// try to aquire protocol handler from IPv4
	ip_proto_register_handler_t regmsg = { IP_USER_MESSAGE + 3, 17 };
	send_ipc( IPv4, 0, &regmsg, sizeof( ip_proto_register_handler_t ), NULL, 0 );
	
	// wait for reply
	receive_ipc_from( IPv4, &code, buf, sizeof( ip_proto_register_handler_reply_t ), NULL, 0 );
	ip_proto_register_handler_reply_t* msg = (ip_proto_register_handler_reply_t*)buf;
	
	// did we succeed?
	if( msg->protocol != 17 || msg->success != 1 )
	{
		// failed for some reason
		grab_console();
		print( "UDP: Could not aquire handler from IPv4 \n" );
		release_console();
		exit_thread_sys();
	}
	grab_console();
	print( "UDP: Aquired handler from IPv4 \n" );
	release_console();
	while( 1 )
	{
		thread_num sender;
		receive_ipc( &sender, &code, buf, BUFFER_SIZE, NULL, 0 );
		switch( *(int*)buf ) // first 4 bytes of buf
		{
			case UDP_USER_MESSAGE + 1: // user_send
				user_send( (udp_user_send_t*)buf, sender );
				break;
				
			case UDP_USER_MESSAGE + 2: // user_recieve
				user_recieve( (udp_user_recieve_t*)buf, sender );
				break;
				
			case UDP_USER_MESSAGE + 3: // user_open_port
				user_open_port( (udp_user_open_port_t*)buf, sender );
				break;
				
			case IP_USER_REPLY + 1: // packet from IPv4
				ip_recieve( (ip_user_recieve_packet_t*)buf, sender );
				break;
				
			default:
				grab_console();
				print( "UDP recieved unknown IPC type; discarding \n" );
				release_console();
				break;
		}
	}
}
