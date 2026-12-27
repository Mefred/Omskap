// Exercise a deferred callback, guest handler readback and masked delivery.
#include <signal.h>
#include <stdio.h>

static volatile sig_atomic_t received;
static void record(int sig) { received += sig; }

int main(void) {
    struct sigaction action = {0}, previous, current;
    action.sa_handler = record;
    action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &previous) ||
        sigaction(SIGUSR1, NULL, &current) || current.sa_handler != record)
        return 1;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) || raise(SIGUSR1) || received)
        return 2;
    if (sigprocmask(SIG_UNBLOCK, &mask, NULL) || received != SIGUSR1)
        return 3;
    if (raise(SIGUSR1) || received != 2 * SIGUSR1 ||
        sigaction(SIGUSR1, &previous, NULL))
        return 4;
    printf("%d\n", (int)received);
    return 0;
}
