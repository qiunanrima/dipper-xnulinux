/* Synthetic host exercises only: never links a PIL, modem, or firmware loader. */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xnl49_mpss_watch.c"

static unsigned int tests;
static void clean(void)
{
	/* Test-only process memory. The kernel code exposes no reset interface. */
	memset(&obs, 0, sizeof(obs));
}

static void check(int ok, const char *label)
{
	if (!ok) {
		fprintf(stderr, "check failed: %s\n", label);
		exit(1);
	}
	printf("PASS %s\n", label);
	tests++;
}

static void print_snapshot(void)
{
	char b[PAGE_SIZE];
	ssize_t n;

	n = xnl49_mpss_show(b);
	assert(n > 0 && n < 180 && n == (ssize_t)strlen(b));
	printf("SAMPLE %s", b);
}

static void note(enum xnl49_mpss_event evt, int v)
{
	xnl49_mpss_note("modem", evt, v);
}

static void *thread_run(void *ptr)
{
	unsigned int i;
	unsigned int *winners = ptr;

	for (i = 0; i < 128; i++) {
		if (xnl49_mpss_first("modem", "modem.mdt")) {
			(*winners)++;
			xnl49_mpss_result(-ENOENT);
		}
		note(XNL49_SUBSCRIBED, 0);
	}
	return NULL;
}

static void race(void)
{
	pthread_t threads[8];
	unsigned int i, n = 0;
	unsigned int winners[8] = {0};

	clean();
	for (i = 0; i < 8; i++)
		assert(!pthread_create(&threads[i], NULL, thread_run, winners+i));
	for (i = 0; i < 8; i++) {
		assert(!pthread_join(threads[i], NULL));
		n += winners[i];
	}
	check(n == 1 && obs.first == MDT_NOT_FOUND && !obs.invalid,
	      "exactly-one-first-across-threads");
	check(obs.mdt == 1024 && obs.notify == 1024,
	      "no-lost-counters-across-threads");
	print_snapshot();
}

int main(void)
{
	unsigned int i;
	int rc[] = {0, -ENOENT, -EAGAIN, -ETIMEDOUT, -EIO};
	unsigned int want[] = {2, 3, 4, 5, 6};
	const char *labels[] = {"mdt-supplied", "mdt-enoent", "mdt-eagain-not-timeout",
				"mdt-timeout", "mdt-other-error"};

	clean();
	print_snapshot();
	check(!obs.invalid && !obs.notify && !obs.requests && !obs.first,
	      "cold-empty");
	xnl49_mpss_note(NULL, XNL49_LOOKUP, 0);
	xnl49_mpss_note("other", XNL49_SUBSCRIBED, 0);
	check(!obs.notify && !obs.requests, "foreign-notifications-ignored");
	check(!xnl49_mpss_first(NULL, "modem.mdt") &&
	      !xnl49_mpss_first("modem", NULL) &&
	      !xnl49_mpss_first("modem", "mba.mbn") &&
	      !xnl49_mpss_first("other", "modem.mdt") &&
	      !xnl49_mpss_first("modem", "modem.mdt.extra") &&
	      !obs.mdt, "exact-descriptor-and-file-only");
	note(XNL49_SUBSCRIBED, 0);
	check(obs.notify == 1 && !obs.requests && !obs.held, "notifier-not-owner");
	print_snapshot();
	note(XNL49_LOOKUP, 0);
	check(obs.requests == 1 && obs.failed == 1 && !obs.starts,
	      "lookup-not-found-before-start");
	print_snapshot();
	note(XNL49_LOOKUP, 1);
	note(XNL49_START_ATTEMPT, 0);
	check(obs.starts == 1 && !obs.granted && !obs.first,
	      "start-attempt-not-grant");
	print_snapshot();
	check(xnl49_mpss_first("modem","modem.mdt") && obs.first == 1,
	      "first-pending");
	print_snapshot();
	check(!xnl49_mpss_first("modem","modem.mdt") && obs.first == 1,
	      "overlapping-request-not-first");
	xnl49_mpss_result(-EAGAIN);
	note(XNL49_GET_ERROR, 0);
	check(obs.first == 4 && obs.failed == 2 && !obs.held,
	      "explicit-error-not-held");
	print_snapshot();
	note(XNL49_LOOKUP, 1);
	note(XNL49_START_ATTEMPT, 0);
	check(!xnl49_mpss_first("modem", "modem.mdt") && obs.first == 4,
	      "later-request-cannot-overwrite-first");
	note(XNL49_GRANTED, 1);
	check(obs.granted == 1 && obs.held && obs.first == 4,
	      "retry-ref-independent-of-first-failure");
	print_snapshot();
	note(XNL49_LOOKUP, 1);
	note(XNL49_GRANTED, 2);
	check(obs.requests == 4 && obs.starts == 2 && obs.granted == 2
	      && obs.held, "additional-grant-no-new-start");
	print_snapshot();
	note(XNL49_LAST_PUT, 0);
	check(!obs.held && obs.last_put == 1, "last-release-clears-held");
	print_snapshot();
	note(XNL49_REMOVED, 0);
	check(obs.invalid, "unregister-detects-lifetime-boundary");
	print_snapshot();

	for (i = 0; i < sizeof(rc)/sizeof(rc[0]); i++) {
		clean();
		assert(xnl49_mpss_first("modem", "modem.mdt"));
		xnl49_mpss_result(rc[i]);
		check(obs.first == want[i] && !obs.invalid && !obs.held,
		      labels[i]);
		print_snapshot();
	}
	clean();
	note(XNL49_LOOKUP, 1);
	note(XNL49_START_ATTEMPT, 0);
	assert(xnl49_mpss_first("modem", "modem.mdt"));
	xnl49_mpss_result(0);
	note(XNL49_GET_ERROR, 0);
	check(obs.first == 2 && obs.failed == 1 && !obs.held,
	      "file-returned-does-not-imply-start");
	print_snapshot();
	clean();
	xnl49_mpss_result(0);
	check(obs.invalid, "unpaired-result-fails-closed");
	clean();
	note(XNL49_LAST_PUT, 0);
	check(obs.invalid, "unpaired-release-fails-closed");
	clean();
	note(XNL49_GRANTED, 0);
	check(obs.invalid, "invalid-reference-fails-closed");
	clean();
	for (i = 0; i < 65536; i++)
		note(XNL49_SUBSCRIBED, 0);
	check(obs.notify == 65535 && obs.invalid, "saturation-not-wrap");
	print_snapshot();
	race();
	printf("PASS total=%u\n", tests);
	return 0;
}
