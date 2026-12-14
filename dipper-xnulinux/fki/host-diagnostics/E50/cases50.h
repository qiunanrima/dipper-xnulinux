/* SPDX-License-Identifier: GPL-2.0-only */
/* Only included in the private E48 normal path; S1:E1 opened and taken. */
#define RUN(op,s,e,o,n) e50_submit(G_##op,s,e,o,n,P_RUN,jiffies+HZ)
#define RX(s,e,o,n) g47_owner_op(G_RX,s,e,o,n)
	/* First write to an empty ring and a close before any take. The
	 * second write, to a nonempty ring, must not raise another edge. */
	T(RUN(PUT,1,1,0,4),4);
	T(ea.notified,2);
	T(O(PEEK,1,1),1);
	T(RUN(PUT,1,1,4,3),3);
	T(ea.notified,2);
	T(RUN(LEAVE,1,1,0,0),0);
	T(ea.notified,3);
	T(O(PEEK,1,1),1);
	T(O(PEEK,1,1),1);
	T(e48_consume(1,1),1);
	T(e48_consume(1,1),0);
	T(O(HUP,1,1),1);
	T(RX(1,1,0,7),7);
	T(RX(1,1,7,1),0);
	e50.merged++;
	/* Same session, new peer. Neither the old peer nor an old take
	 * may destroy the current event. Reopen invalidates that event. */
	T(RUN(CLAIM,1,2,0,0),0);
	T(ea.notified,4);
	T(RUN(PUT,1,1,7,4),-ESTALE);
	T(O(PEEK,1,1),-ESTALE);
	T(e48_consume(1,1),-ESTALE);
	T(O(PEEK,1,2),1);
	T(O(HUP,1,2),1);
	T(ea.notified,4);
	e50.old_epoch++;
	T(O(REOPEN,1,2),0);
	T(e48_consume(2,2),0);
	T(O(HUP,2,2),0);
	e50.invalidated++;
	/* Same peer, new session. Delayed close cannot eat the new edge. */
	T(RUN(PUT,2,2,7,4),4);
	T(RUN(LEAVE,1,2,0,0),-ESTALE);
	T(ea.notified,5);
	T(O(PEEK,1,2),-ESTALE);
	T(e48_consume(1,2),-ESTALE);
	T(O(HUP,2,2),0);
	T(e48_consume(2,2),1);
	T(e48_consume(2,2),0);
	T(RX(2,2,7,4),4);
	e50.old_session++;
	/* Freeing the very first room raises once; the next pull does not. */
	T(g47_owner_op(G_TX,2,2,0,64),64);
	T(RUN(PULL,2,2,0,4),4);
	T(ea.notified,6);
	T(RUN(PULL,2,2,4,3),3);
	T(ea.notified,6);
	T(e48_wait(2,2,HZ,E_NOW),1);
	T(e48_consume(2,2),1);
	T(e48_consume(2,2),0);
	T(ea.pre,2);
	T(ea.slept,0);
	T(e50.run,9);
	T(e50.run_edges,5);
	if (ea.selected) {
		/* CPU1 posts after the last empty PEEK but strictly before
		 * CPU0 first calls schedule_timeout, with no extra taker. */
		T(e48_wait(2,2,HZ,E50_GAP),1);
		T(e48_answer(),4);
		T(ea.slept,0);
		T(ea.notified,7);
		T(e48_consume(2,2),1);
		T(e48_consume(2,2),0);
		T(RX(2,2,11,4),4);
		/* Identical window but stale sender and two empty hints. */
		T(e48_wait(2,2,HZ/8,E50_NOISE),-ETIMEDOUT);
		T(e48_answer(),-ESTALE);
		T(ea.notified,7);
		T(e48_consume(2,2),0);
		T(RX(2,2,11,4),0);
		T(ea.timeouts,1);
		e50.no_data++;
	}
	/* A genuine asleep-owner wake still works after all prior cases. */
	T(e48_send(G_LEAVE,2,2,0,0,true),0);
	T(e48_wait(2,2,HZ,E_RELEASE_PEER),1);
	T(e48_answer(),0);
	T(O(HUP,2,2),1);
	T(e48_consume(2,2),1);
	T(e48_consume(2,2),0);
	T(O(CLOSE,2,2),0);
	T(ea.sent,ea.replies);
	T(ea.sleep_wake,1);
	T(ea.notified,7+ea.selected);
	T(e50.invalid,0);
	e50.checks = ea.tests;
	return 0;
#undef RX
#undef RUN
