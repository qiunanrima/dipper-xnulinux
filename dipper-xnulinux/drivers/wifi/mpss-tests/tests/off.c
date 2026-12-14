#include "xnl49_mpss_watch.h"
int main(void)
{
	int x = 0;
	xnl49_mpss_note(unknown_subsystem, unknown_event, ++x);
	return x;
}
