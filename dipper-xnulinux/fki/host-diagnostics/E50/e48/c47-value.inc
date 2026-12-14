/* SPDX-License-Identifier: GPL-2.0-only */
/* Private value subset from pinned chan49.c:26-36,91-102,139,153-162. */
enum { C4_FKI, C4_PEER, C4_SIZE = 64 };
struct c4_fifo {
	u8 bytes[C4_SIZE];
	unsigned int pos, count;
};
struct c4_end {
	struct c4_fifo inbox;
	bool open, hup;
};
struct c4_channel {
	struct c4_end end[2];
};
/* Consume our unread input on leaving; preserve the other end's old input.
 * A late opener must never erase HUP at the still-finishing end. */
static void c4_depart(struct c4_channel *c, int who, bool reopen)
{
	struct c4_end *self = &c->end[who];
	struct c4_end *other = &c->end[who ^ 1];

	if (other->open && !self->hup)
		other->hup = true;
	memzero_explicit(self, sizeof(*self));
	self->open = reopen;
}
enum c4_action { C4_OPEN, C4_CLOSE, C4_REOPEN };
static int c47_value(struct c4_channel *c, enum c4_action op)
{
	int rc = 0;
	if (op == C4_OPEN) {
		if (c->end[C4_FKI].open)
			rc = -EBUSY;
		else
			c->end[C4_FKI].open = true;
	} else if (!c->end[C4_FKI].open) {
		rc = -EBADF;
	} else {
		c4_depart(c, C4_FKI, op == C4_REOPEN);
	}
	return rc;
}
