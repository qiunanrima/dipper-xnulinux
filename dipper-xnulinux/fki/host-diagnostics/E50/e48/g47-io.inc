static long c4_room(struct c4_channel *c, int who)
{
	struct c4_end *self = &c->end[who];
	struct c4_end *other = &c->end[who ^ 1];

	if (!self->open)
		return -EBADF;
	if (self->hup || !other->open)
		return -EPIPE;
	if (other->hup)
		return 0;
	return C4_SIZE - other->inbox.count;
}

static unsigned int c4_pull(struct c4_fifo *f, void *dst, unsigned long len)
{
	unsigned int take = min_t(unsigned long, f->count, len);
	unsigned int a = min(take, C4_SIZE - f->pos);

	if (!take)
		return 0;
	memcpy(dst, f->bytes + f->pos, a);
	memcpy((u8 *)dst + a, f->bytes, take - a);
	memzero_explicit(f->bytes + f->pos, a);
	memzero_explicit(f->bytes, take - a);
	f->pos = (f->pos + take) % C4_SIZE;
	f->count -= take;
	return take;
}

static long c4_push(struct c4_channel *c, int who, const void *src, unsigned long len)
{
	struct c4_fifo *f = &c->end[who ^ 1].inbox;
	long avail = c4_room(c, who);
	unsigned int put, a, pos;

	if (avail <= 0)
		return avail;
	put = min_t(unsigned long, avail, len);
	if (!put)
		return 0;
	pos = (f->pos + f->count) % C4_SIZE;
	a = min(put, C4_SIZE - pos);
	memcpy(f->bytes + pos, src, a);
	memcpy(f->bytes, (const u8 *)src + a, put - a);
	f->count += put;
	return put;
}

