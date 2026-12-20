#define main uar_race_program_main
#define send test_send
#define poll test_poll
#include "../src/uar_race.c"
#undef main
#undef send
#undef poll

struct uar_profile g_profile;

int uar_deliver_root(void) { return -1; }
int pwn_root_via_ptrace(void) { return -1; }
void tool_log_flat(const char *line) { (void)line; }

struct send_reply {
	ssize_t result;
	int error;
};

static struct send_reply send_replies[8];
static size_t send_reply_count;
static size_t send_call_count;
static size_t poll_call_count;
static const void *seen_data[8];
static size_t seen_length[8];
static unsigned char payload[524288];

ssize_t test_send(int descriptor, const void *data, size_t length, int flags)
{
	size_t index = send_call_count;

	(void)descriptor;
	(void)flags;
	if (index >= send_reply_count) {
		errno = ENOSYS;
		return -1;
	}
	seen_data[index] = data;
	seen_length[index] = length;
	send_call_count++;
	if (send_replies[index].result < 0) {
		errno = send_replies[index].error;
		return -1;
	}
	return send_replies[index].result;
}

int test_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	(void)timeout;
	poll_call_count++;
	if (count != 1 || fds == NULL) {
		errno = EINVAL;
		return -1;
	}
	fds[0].revents = POLLOUT;
	return 1;
}

static void reset_sender(void)
{
	memset(send_replies, 0, sizeof(send_replies));
	memset(seen_data, 0, sizeof(seen_data));
	memset(seen_length, 0, sizeof(seen_length));
	send_reply_count = 0;
	send_call_count = 0;
	poll_call_count = 0;
}

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); \
		return 1; \
	} \
} while (0)

static int test_full_send(void)
{
	size_t sent = 7;
	int rc;

	reset_sender();
	send_replies[0].result = (ssize_t)sizeof(payload);
	send_reply_count = 1;
	rc = send_all_nonblocking(0, payload, sizeof(payload), &sent);
	CHECK(rc == 0);
	CHECK(sent == sizeof(payload));
	CHECK(send_call_count == 1);
	CHECK(poll_call_count == 0);
	CHECK(seen_data[0] == payload);
	CHECK(seen_length[0] == sizeof(payload));
	return 0;
}

static int test_partial_send_and_retry(void)
{
	size_t sent = 0;
	int rc;

	reset_sender();
	send_replies[0] = (struct send_reply){ .result = 100000 };
	send_replies[1] = (struct send_reply){ .result = -1, .error = EINTR };
	send_replies[2] = (struct send_reply){ .result = 200000 };
	send_replies[3] = (struct send_reply){ .result = -1, .error = EAGAIN };
	send_replies[4] = (struct send_reply){ .result = 224288 };
	send_reply_count = 5;
	rc = send_all_nonblocking(0, payload, sizeof(payload), &sent);
	CHECK(rc == 0);
	CHECK(sent == sizeof(payload));
	CHECK(send_call_count == 5);
	CHECK(poll_call_count == 1);
	CHECK(seen_length[0] == 524288);
	CHECK(seen_length[1] == 424288);
	CHECK(seen_length[2] == 424288);
	CHECK(seen_length[3] == 224288);
	CHECK(seen_length[4] == 224288);
	CHECK(seen_data[1] == payload + 100000);
	CHECK(seen_data[2] == payload + 100000);
	CHECK(seen_data[3] == payload + 300000);
	CHECK(seen_data[4] == payload + 300000);
	return 0;
}

static int test_zero_send(void)
{
	size_t sent = 0;
	int rc;

	reset_sender();
	send_replies[0].result = 0;
	send_reply_count = 1;
	rc = send_all_nonblocking(0, payload, sizeof(payload), &sent);
	CHECK(rc == EIO);
	CHECK(sent == 0);
	return 0;
}

static int test_error_after_partial_send(void)
{
	size_t sent = 0;
	int rc;

	reset_sender();
	send_replies[0] = (struct send_reply){ .result = 100 };
	send_replies[1] = (struct send_reply){ .result = -1, .error = ECONNRESET };
	send_reply_count = 2;
	rc = send_all_nonblocking(0, payload, sizeof(payload), &sent);
	CHECK(rc == ECONNRESET);
	CHECK(sent == 100);
	return 0;
}

int main(void)
{
	int failures = 0;

	global_deadline_ns = monotonic_ns() + UINT64_C(5000000000);
	failures += test_full_send();
	failures += test_partial_send_and_retry();
	failures += test_zero_send();
	failures += test_error_after_partial_send();
	if (failures != 0)
		return 1;
	printf("old_send_test: 4 tests passed\n");
	return 0;
}
