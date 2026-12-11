// SPDX-License-Identifier: GPL-2.0-only
/*
 * Byte channels between the foreign kernel and Linux user processes (fki.h): /dev/xnu-chan0, /dev/xnu-chan1.
 *
 * A channel is two rings of bytes, one each way, each with one producer and one consumer. A ring's head is its
 * producer's to move and its tail its consumer's, so neither side waits for the other to move bytes: the foreign
 * kernel's calls (fki_chan_read, fki_chan_write) run with interrupts off and let no Linux run. The device has one
 * reader and one writer at a time (rd, wr); the foreign kernel sees to its own.
 *
 * What the other side may be waiting for is said when it happens, and only then: bytes into a ring that was empty, room
 * in one that was full, an end opening or closing. To the device's sleepers that is a wakeup, to the foreign kernel a
 * host event (fki_event_raise). Each side moves its own index, then (smp_mb) reads the other's: of a consumer that
 * finds its ring empty and a producer that adds to it, at least one sees what the other did.
 *
 * The ends' state changes, and a producer's head moves, under the channel's spinlock. Bytes become readable only while
 * the end that reads them is open and in the stream they were written in, and an end opens with its ring's tail brought
 * up to the head: it never reads what was written before it opened.
 *
 * A stream is two ends open together. It is over when one of them closes, and that is kept for the other (ST_*_HUP)
 * until the other closes or opens again itself, whoever opens the closed end meanwhile: the other reads what is left and
 * then the end of the stream, its writes are refused, and the new opener's find no room. So a writer whose reader went
 * away while it copied its bytes in does not publish them to the next reader, and no byte of one stream follows the
 * last byte of another without an end between them.
 *
 * The state is stored with a release and read with an acquire, before the rings: who reads that a stream is over reads
 * a head with every byte published before the close; who reads an end open reads the tail its open set.
 */
#include <linux/fki.h>
#include "fki_internal.h"
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#define CHAN_RING (1U << 18)		/* bytes each way; a power of two: the indices run free, as u32 */

struct chan_ring {
	u8 *buf;
	u32 head ____cacheline_aligned_in_smp;	/* bytes written, ever: the producer's */
	u32 tail ____cacheline_aligned_in_smp;	/* bytes read, ever: the consumer's */
};

#define ST_DEV		(1U << 0)	/* the device is open */
#define ST_FOREIGN	(1U << 1)	/* the foreign kernel's end is open */
#define ST_DEV_HUP	(1U << 2)	/* the device's stream is over: the foreign end, open with it, has closed */
#define ST_FOREIGN_HUP	(1U << 3)	/* the foreign end's stream is over: the device, open with it, has closed */
#define ST_HUP(end)	((end) << 2)
#define ST_PEER(end)	((end) ^ (ST_DEV | ST_FOREIGN))

struct chan {
	struct chan_ring in, out;	/* to the foreign kernel, from it */
	raw_spinlock_t lock;
	unsigned int state;		/* ST_*: written under lock, with a release */
	wait_queue_head_t wait;		/* the device's readers, writers and pollers */
	struct mutex rd, wr;
	struct miscdevice dev;
	char name[24];
};
static struct chan chans[FKI_CHANNELS];

/*
 * The bytes to read and the room to write. Exact for the ring's consumer and its producer. Anybody else (a poll beside
 * a read or a write of the same file) reads the index that moves under it first, so that the other one is never the
 * older of the two; the first may then be an old one, and the answer says there is something rather than nothing.
 */
static u32 ring_bytes(const struct chan_ring *r)
{
	u32 tail = smp_load_acquire(&r->tail);
	u32 n = smp_load_acquire(&r->head) - tail;

	return min(n, CHAN_RING);
}

static u32 ring_room(const struct chan_ring *r)
{
	u32 head = smp_load_acquire(&r->head);
	u32 n = head - smp_load_acquire(&r->tail);

	return n > CHAN_RING ? CHAN_RING : CHAN_RING - n;
}

/*
 * What a write of an end meets: -EPIPE (the other end is not open, or this end's stream is over), 0 (no room, whatever
 * the ring holds: the other end has the end of its stream to read first), 1 (the ring's room).
 */
static int chan_tx(unsigned int state, unsigned int end)
{
	if (!(state & ST_PEER(end)) || (state & ST_HUP(end)))
		return -EPIPE;
	return !(state & ST_HUP(ST_PEER(end)));
}

/* An end leaves its stream (it closes, or begins again): if the other end was in it too, it is over for that one */
static unsigned int chan_left(unsigned int state, unsigned int end)
{
	if ((state & ST_PEER(end)) && !(state & ST_HUP(end)))
		state |= ST_HUP(ST_PEER(end));
	return state & ~ST_HUP(end);
}

/* Open an end, whose ring to read starts empty. -EBUSY: it is open. */
static int chan_end_open(struct chan *c, unsigned int end, struct chan_ring *rx)
{
	unsigned long flags;
	int err = -EBUSY;

	raw_spin_lock_irqsave(&c->lock, flags);
	if (!(c->state & end)) {
		WRITE_ONCE(rx->tail, rx->head);
		smp_store_release(&c->state, c->state | end);
		err = 0;
	}
	raw_spin_unlock_irqrestore(&c->lock, flags);
	return err;
}

static void chan_end_close(struct chan *c, unsigned int end)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&c->lock, flags);
	smp_store_release(&c->state, chan_left(c->state, end) & ~end);
	raw_spin_unlock_irqrestore(&c->lock, flags);
}

/* The producer's: the n bytes it put at r's head become readable, when its end's writes still go */
static int chan_publish(struct chan *c, struct chan_ring *r, unsigned int end, u32 n)
{
	unsigned long flags;
	int err = -EPIPE;

	raw_spin_lock_irqsave(&c->lock, flags);
	if (chan_tx(c->state, end) > 0) {
		smp_store_release(&r->head, r->head + n);
		err = 0;
	}
	raw_spin_unlock_irqrestore(&c->lock, flags);
	return err;
}

/* ---- the device's side ---- */

/* The foreign kernel may be waiting for what the device's side just did */
static void chan_event(struct chan *c)
{
	if (smp_load_acquire(&c->state) & ST_FOREIGN)
		fki_event_raise(FKI_EVENT_CHAN(c - chans));
}

static bool chan_dev_readable(struct chan *c)
{
	unsigned int state = smp_load_acquire(&c->state);	/* before the ring: what the foreign end wrote before it closed is read first */

	return ring_bytes(&c->out) || (state & ST_DEV_HUP);
}

static bool chan_dev_writable(struct chan *c)	/* or the write is refused: no reason to wait either way */
{
	int tx = chan_tx(smp_load_acquire(&c->state), ST_DEV);

	return tx < 0 || (tx && ring_room(&c->in));
}

static ssize_t chan_dev_read(struct file *f, char __user *buf, size_t n, loff_t *off)
{
	struct chan *c = f->private_data;
	struct chan_ring *r = &c->out;
	u32 tail, k, o, first;
	ssize_t ret;

	if (!n)
		return 0;
	ret = mutex_lock_interruptible(&c->rd);
	if (ret)
		return ret;
	for (;;) {
		unsigned int state = smp_load_acquire(&c->state);

		k = ring_bytes(r);
		if (k)
			break;
		ret = 0;
		if (state & ST_DEV_HUP)
			goto out;
		ret = -EAGAIN;
		if (f->f_flags & O_NONBLOCK)
			goto out;
		ret = wait_event_interruptible(c->wait, chan_dev_readable(c));
		if (ret)
			goto out;
	}
	tail = r->tail;
	k = min_t(size_t, k, n);
	o = tail & (CHAN_RING - 1);
	first = min(k, CHAN_RING - o);
	ret = -EFAULT;
	if (copy_to_user(buf, r->buf + o, first) || copy_to_user(buf + first, r->buf, k - first))
		goto out;
	smp_store_release(&r->tail, tail + k);
	smp_mb();
	if (READ_ONCE(r->head) - tail == CHAN_RING)	/* it was full */
		chan_event(c);
	ret = k;
out:
	mutex_unlock(&c->rd);
	return ret;
}

/* All of it, waiting for room, unless the file does not block: then what fits now. */
static ssize_t chan_dev_write(struct file *f, const char __user *buf, size_t n, loff_t *off)
{
	struct chan *c = f->private_data;
	struct chan_ring *r = &c->in;
	size_t done = 0;
	ssize_t ret;

	ret = mutex_lock_interruptible(&c->wr);
	if (ret)
		return ret;
	while (done < n) {
		int tx = chan_tx(smp_load_acquire(&c->state), ST_DEV);
		u32 head = r->head, k, o, first;

		ret = -EPIPE;
		if (tx < 0)
			break;
		k = tx ? min_t(size_t, n - done, ring_room(r)) : 0;
		if (!k) {
			ret = -EAGAIN;
			if (f->f_flags & O_NONBLOCK)
				break;
			ret = wait_event_interruptible(c->wait, chan_dev_writable(c));
			if (ret)
				break;
			continue;
		}
		o = head & (CHAN_RING - 1);
		first = min(k, CHAN_RING - o);
		ret = -EFAULT;
		if (copy_from_user(r->buf + o, buf + done, first) || copy_from_user(r->buf, buf + done + first, k - first))
			break;
		ret = chan_publish(c, r, ST_DEV, k);
		if (ret)
			break;
		done += k;
		smp_mb();
		if (READ_ONCE(r->tail) == head)		/* it was empty */
			chan_event(c);
	}
	mutex_unlock(&c->wr);
	return done ? (ssize_t)done : ret;
}

static __poll_t chan_dev_poll(struct file *f, poll_table *pt)
{
	struct chan *c = f->private_data;
	unsigned int state;
	__poll_t mask = 0;

	poll_wait(f, &c->wait, pt);
	smp_mb();	/* on the queue, then the state and the rings: chan_wake() looks at the queue after they changed */
	state = smp_load_acquire(&c->state);
	if (ring_bytes(&c->out))
		mask |= EPOLLIN | EPOLLRDNORM;
	if (chan_tx(state, ST_DEV) > 0 && ring_room(&c->in))
		mask |= EPOLLOUT | EPOLLWRNORM;
	if (state & ST_DEV_HUP)
		mask |= EPOLLHUP;
	return mask;
}

static int chan_dev_open(struct inode *i, struct file *f)
{
	struct chan *c = container_of(f->private_data, struct chan, dev);	/* misc_open() left the miscdevice there */
	int err = chan_end_open(c, ST_DEV, &c->out);

	if (err)
		return err;
	f->private_data = c;
	chan_event(c);
	return stream_open(i, f);
}

static int chan_dev_release(struct inode *i, struct file *f)
{
	struct chan *c = f->private_data;

	chan_end_close(c, ST_DEV);
	chan_event(c);
	return 0;
}

static const struct file_operations chan_fops = {
	.owner = THIS_MODULE,
	.open = chan_dev_open,
	.release = chan_dev_release,
	.read = chan_dev_read,
	.write = chan_dev_write,
	.poll = chan_dev_poll,
};

/* ---- the foreign kernel's side ---- */

static void chan_wake_body(void *p)
{
	struct chan *c = p;

	wake_up_interruptible(&c->wait);
}

/*
 * The device's sleepers may be waiting for what the foreign kernel just did. From inside fki_enter() the wakeup runs on
 * a stack of Linux's, as fki_hostcall() wakes its service: what it calls (a poller's callback, the scheduler) is not
 * for the foreign kernel's stack.
 */
static void chan_wake(struct chan *c)
{
	if (!wq_has_sleeper(&c->wait))
		return;
	if (irqs_disabled())
		fki_linux_runs_ext(chan_wake_body, c);
	else
		chan_wake_body(c);
}

int fki_chan_open(unsigned int chan)
{
	struct chan *c = &chans[chan < FKI_CHANNELS ? chan : 0];
	int err;

	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return -ENODEV;
	err = chan_end_open(c, ST_FOREIGN, &c->in);
	if (!err)
		chan_wake(c);
	return err;
}
EXPORT_SYMBOL(fki_chan_open);

void fki_chan_close(unsigned int chan)
{
	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return;
	chan_end_close(&chans[chan], ST_FOREIGN);
	chan_wake(&chans[chan]);
}
EXPORT_SYMBOL(fki_chan_close);

/* A close and an open under one hold of the lock: the device never finds the foreign end closed between them */
int fki_chan_reopen(unsigned int chan)
{
	struct chan *c = &chans[chan < FKI_CHANNELS ? chan : 0];
	unsigned long flags;
	int err = -EBADF;

	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return -ENODEV;
	raw_spin_lock_irqsave(&c->lock, flags);
	if (c->state & ST_FOREIGN) {
		WRITE_ONCE(c->in.tail, c->in.head);
		smp_store_release(&c->state, chan_left(c->state, ST_FOREIGN));
		err = 0;
	}
	raw_spin_unlock_irqrestore(&c->lock, flags);
	if (!err)
		chan_wake(c);
	return err;
}
EXPORT_SYMBOL(fki_chan_reopen);

long fki_chan_read(unsigned int chan, void *buf, unsigned long len)
{
	struct chan *c = &chans[chan < FKI_CHANNELS ? chan : 0];
	struct chan_ring *r = &c->in;
	u32 tail, k, o, first;

	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return -ENODEV;
	if (!(smp_load_acquire(&c->state) & ST_FOREIGN))
		return -EBADF;
	tail = r->tail;
	k = min_t(unsigned long, len, ring_bytes(r));
	if (!k)
		return 0;
	o = tail & (CHAN_RING - 1);
	first = min(k, CHAN_RING - o);
	memcpy(buf, r->buf + o, first);
	memcpy(buf + first, r->buf, k - first);
	smp_store_release(&r->tail, tail + k);
	smp_mb();
	if (READ_ONCE(r->head) - tail == CHAN_RING)	/* it was full */
		chan_wake(c);
	return k;
}
EXPORT_SYMBOL(fki_chan_read);

long fki_chan_write(unsigned int chan, const void *buf, unsigned long len)
{
	struct chan *c = &chans[chan < FKI_CHANNELS ? chan : 0];
	struct chan_ring *r = &c->out;
	unsigned int state;
	u32 head, k, o, first;
	int err;

	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return -ENODEV;
	state = smp_load_acquire(&c->state);
	if (!(state & ST_FOREIGN))
		return -EBADF;
	err = chan_tx(state, ST_FOREIGN);
	if (err < 0)
		return err;
	head = r->head;
	k = err ? min_t(unsigned long, len, ring_room(r)) : 0;
	if (!k)
		return 0;
	o = head & (CHAN_RING - 1);
	first = min(k, CHAN_RING - o);
	memcpy(r->buf + o, buf, first);
	memcpy(r->buf, buf + first, k - first);
	err = chan_publish(c, r, ST_FOREIGN, k);
	if (err)
		return err;
	smp_mb();
	if (READ_ONCE(r->tail) == head)			/* it was empty */
		chan_wake(c);
	return k;
}
EXPORT_SYMBOL(fki_chan_write);

unsigned int fki_chan_state(unsigned int chan, unsigned long *in, unsigned long *out)
{
	unsigned int state;

	if (in)
		*in = 0;
	if (out)
		*out = 0;
	if (!smp_load_acquire(&fki_initialized) || chan >= FKI_CHANNELS)
		return 0;
	state = smp_load_acquire(&chans[chan].state);	/* before the rings: with FKI_CHAN_HUP, *in is all there will be to read */
	if (!(state & ST_FOREIGN))
		return 0;
	if (in)
		*in = ring_bytes(&chans[chan].in);
	if (out && chan_tx(state, ST_FOREIGN) > 0)
		*out = ring_room(&chans[chan].out);
	return (state & ST_DEV ? FKI_CHAN_OPEN : 0) | (state & ST_FOREIGN_HUP ? FKI_CHAN_HUP : 0);
}
EXPORT_SYMBOL(fki_chan_state);

/* ---- module init / exit ---- */

void fki_chan_exit(void)
{
	struct chan *c;

	for (c = chans; c < chans + FKI_CHANNELS; c++) {
		if (c->dev.this_device)
			misc_deregister(&c->dev);
		c->dev.this_device = NULL;
		vfree(c->in.buf);
		vfree(c->out.buf);
		c->in.buf = c->out.buf = NULL;
	}
}

int fki_chan_init(void)
{
	struct chan *c;
	int err;

	for (c = chans; c < chans + FKI_CHANNELS; c++) {
		raw_spin_lock_init(&c->lock);
		init_waitqueue_head(&c->wait);
		mutex_init(&c->rd);
		mutex_init(&c->wr);
		c->in.buf = vzalloc(CHAN_RING);
		c->out.buf = vzalloc(CHAN_RING);
		err = -ENOMEM;
		if (!c->in.buf || !c->out.buf)
			goto fail;
		snprintf(c->name, sizeof(c->name), "xnu-chan%d", (int)(c - chans));
		c->dev.minor = MISC_DYNAMIC_MINOR;
		c->dev.name = c->name;
		c->dev.fops = &chan_fops;
		c->dev.mode = 0600;
		err = misc_register(&c->dev);
		if (err) {
			c->dev.this_device = NULL;
			goto fail;
		}
	}
	return 0;
fail:
	fki_chan_exit();
	return err;
}
