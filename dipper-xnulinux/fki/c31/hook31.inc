	/* Test-only observation after the original owner and interrupt guards. */
	if (c31_trace.gen) {
		if (receipt.generation != c31_trace.gen ||
		    c31_trace.n >= ARRAY_SIZE(c31_trace.ops) ||
		    op == LINUX64_CALL_HALT) {
			c31_trace.mismatch = true;
			return 1;
		}
		c31_trace.ops[c31_trace.n++] = op;
	} else if (op == LINUX64_CALL_IDLE || op == LINUX64_CALL_PREEMPTED) {
		return 1; /* Unextended V1 must still reject these two. */
	}
