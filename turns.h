//              ---- turns.h ----
// this source code (making up part of libudp (the user-space library for UDP))
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef _UDP_TURNS_H
#define _UDP_TURNS_H

// udp.c can only do one thing at once, so threads take turns (in order). No turn should
// wait for longer than UDP_TURN (in 100ths of a second), as nobody else can use UDP meanwhile
#define UDP_TURN 20

void lock_udp(void);
void unlock_udp(void);

#endif
