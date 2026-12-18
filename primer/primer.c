/* primer
Author: Sam DeLaughter

Send UDP packets intended to be dropped, to prime BSR for 5G cellular networks.

For usage information, try `primer -h` or read the `help_string` below.

Compile with:
gcc -O2 -Wall -o primer primer.c -lm
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <math.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <signal.h>
#include <float.h>

#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#define DRY_RUN 0               // Print argument values and exit, for debugging purposes
#define VERSION "0.1"

#pragma region Usage
// Define help string
const char* help_string = "\n\
Usage\n\
    pping [options] <destination>\n\
\n\
Options:\n\
    <destination>       Destination IP address\n\
    -c <count>          Stop after sending <count> packets. Default: unlimited.\n\
    -d                  Set the SO_DEBUG option on the socket being used.\n\
    -g <group_size>     Send packets in bursts of <group_size> at a time before waiting for the next delay interval.  Default: 1.\n\
    -h                  Show this help message and exit.\n\
    -i <interval>       Wait <interval> seconds between packets (on average, if using -P or -u). Mutually exclusive with -r. Default: 1.\n\
    -I <interface>      Bind to the network interface with name <interface>.\n\
    -n <src_port>       Set the source port number to <src_port>. Default: 12345.\n\
    -N <dst_port>       Set the destination port number to <dst_port>. Default: 80.\n\
    -o <offset>         Time packets so that the fractional portion of their timestamps are the same as that of <offset> (in seconds).\n\
    -P                  Use a Poisson distribution insted of a fixed interval delay between packets.\n\
    -q                  Enable quiet mode, to print only summary statistics with no per-packet output.\n\
    -r <rate>           Send <rate> packets per second (on average, if using -P or -u). Mutually exclusive with -i. Default: 1.\n\
    -s <size>           Send UDP payloads with <size> bytes.  An additional 8-byte UDP header will be added. Default: 0.\n\
    -t <TTL>            Set the IP time-to-live field to <TTL>.\n\
    -u <uniform_range>  Send packets at intervals following a uniform distribution with width <uniform_range> around the target interval set by -i/-r.\n\
    -V                  Print the version number and exit.\n\
    -w <deadline>       Stop sending after <deadline> seconds.  Default: unlimited.\n\
    -W <timeout>        Wait <timeout> seconds for replies after the last packet is sent.  Default: 1.\n\
    -x <max_interval>   Wait at most <maximum_interval> seconds between packets.  Enforced by setting any would-be longer delays to instead be this value.  Default: none.\n\
    -X <max_interval>   Wait at most <maximum_interval> seconds between packets.  Enforced by halving any would-be longer delays until they are <= this value.  Default: none.\n\
";

#pragma endregion Usage


#pragma region Static_Variables
// Set default values for command-line arguments
static char*    target_ip   = "127.0.0.1";
static char*    bind_ifname = NULL;
static int      quiet       = 0;
static int      packet_size = 8;
static double   lambda      = 1.0;
static int      count       = -1;
static double   duration    = -1.0;
static double   timeout     = 1.0;
static double   max_delay   = -1;
static double   max_delay_2 = -1;
static int      sock_debug  = 0;
static int      do_poisson = 0;
static double   uniform_range = 0.0;
static int      group_size = 1;
static int      set_ttl = 1; // TTL=1 to drop immediately
static double   offset_seconds = -1.0;
static int      src_port = 12345;
static int      dst_port = 80;

// Initialize other static variables
static int sock;
static struct sockaddr_in addr;
static struct timespec start_ts;
static atomic_int sent_count = 0;
static atomic_bool stop_sender = 0;
#pragma endregion Static_Variables


#pragma region Control_Flow

// Catch ctrl-C signal and stop the sender
static void interrupt_handler(int i) {
    atomic_store(&stop_sender, 1);
}

static void start_interrupt_handler(void) {
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = &interrupt_handler;
    sigaction(SIGINT, &act, NULL);
}

#pragma endregion Control_Flow


#pragma region Time_Helpers
inline double timespec_to_sec(const struct timespec *ts) {
    return (double)ts->tv_sec + (double)ts->tv_nsec / 1e9;
}

// inline double timespec_to_msec(const struct timespec *ts) {
//     return (double)ts->tv_sec * 1e3 + (double)ts->tv_nsec / 1e6;
// }

// inline double timespec_to_nsec(const struct timespec *ts) {
//     return ts->tv_sec * 1e9 + ts->tv_nsec;
// }

struct timespec sec_to_timespec(double seconds) {
    struct timespec ts;
    ts.tv_sec = (time_t)seconds;
    ts.tv_nsec = (long)((seconds - ts.tv_sec) * 1e9);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

// inline struct timespec msec_to_timespec(int64_t msec) {
//     struct timespec ts;
//     ts.tv_sec  = (time_t)(msec / 1000);
//     ts.tv_nsec = (long)((msec % 1000) * 1000000LL);
//     return ts;
// }

inline struct timespec nsec_to_timespec(int64_t nsec) {
    struct timespec ts;
    ts.tv_sec  = (time_t)(nsec / 1000000000LL);
    ts.tv_nsec = (long)(nsec % 1000000000LL);
    return ts;
}

// Get the current time
inline void current_time(struct timespec* ts) {
    clock_gettime(CLOCK_REALTIME, ts);
}

// Compute the difference between two timespecs in seconds
inline double time_diff(struct timespec start, struct timespec stop) {
    return (stop.tv_sec - start.tv_sec) + ((stop.tv_nsec - start.tv_nsec) / 1e9);
}

// Compute the amount of time elapsed since the program started
// static inline double now_elapsed(void) {
//     struct timespec now;
//     current_time(&now);
//     return time_diff(start_ts, now);
// }
#pragma endregion Time_Helpers


#pragma region Network_Helpers
// The standard function for calculating Internet checksums
unsigned short checksum(unsigned short* ptr, int nbytes) {
	register long sum;
	unsigned short oddbyte;
	register short answer;

	sum=0;
	while(nbytes>1) {
		sum+=*ptr++;
		nbytes-=2;
	}
	if(nbytes==1) {
		oddbyte=0;
		*((u_char*)&oddbyte)=*(u_char*)ptr;
		sum+=oddbyte;
	}

	sum = (sum>>16)+(sum & 0xffff);
	sum = sum + (sum>>16);
	answer=(short)~sum;

	return(answer);
}
#pragma endregion Network_Helpers


#pragma region Socket_Configuration
static int set_socket_ttl(int s, int ttl) {
    return setsockopt(s, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
}

static int set_socket_timeout(int s, double duration) {
    int timeout_usec = duration * 1000000;
    int timeout_sec = floor(timeout_usec / 1000000);
    timeout_usec = timeout_usec % 1000000;
    struct timeval tv;
    tv.tv_sec = timeout_sec;
    tv.tv_usec = timeout_usec;
    return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static int set_socket_debug(int s, int enable) {
    return setsockopt(s, SOL_SOCKET, SO_DEBUG, (char *)&enable, sizeof(enable));
}

static int set_socket_bind_ifname(int s, char* ifname) {
    return setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, ifname, strlen(ifname) + 1);
}

#pragma endregion Socket_Options


#pragma region Delay_Computation

static void poisson_delay(struct timespec* ts, double lambda) {
    double u;
    do {
        u = (double)rand() / ((double)RAND_MAX + 1.0);
    } while (u <= 0.0); // avoid log(0)
    double seconds = -log(u) / lambda;

    if (max_delay >= 0) {
        seconds = fmin(seconds, max_delay);
    } else if (max_delay_2 > 0) {
        while (seconds > max_delay_2) {
            seconds = seconds / 2.0;
        }
    }

    *ts = sec_to_timespec(seconds);
}

static void uniform_delay(struct timespec* ts, double lambda, double range) {
    double  center    = 1.0 / lambda;
    int64_t center_ns = (int64_t)(center * 1e9);
    int64_t range_ns  = (int64_t)(range * 1e9);
    int64_t offset_ns = (int64_t)((double)rand() / ((double)RAND_MAX + 1.0) * range_ns) - (range_ns/2);
    int64_t total_ns  = center_ns + offset_ns;

    *ts = nsec_to_timespec(total_ns);
}

static void fixed_delay(struct timespec* ts, double lambda) {
    double seconds = 1.0/lambda;
    ts->tv_sec = (time_t)seconds;
    ts->tv_nsec = (long)((seconds - ts->tv_sec) * 1e9);
}

static void offset_delay(struct timespec* ts, double offset) {
    struct timespec now;
    current_time(&now);
    double now_seconds = timespec_to_sec(&now);
    double diff = fmod(offset - now_seconds, 1.0);
    if (diff < 0.0)
        diff += 1.0;
    *ts = sec_to_timespec(diff);
}

static void zero_delay(struct timespec* ts) {
    ts->tv_sec = (time_t)0;
    ts->tv_nsec = (long)0;
}

#pragma endregion Delay_Functions

// Parse command-line arguments
void parse_args(int argc, char* argv[]) {
    int got_interval_arg = 0, got_rate_arg = 0; // For exclusivity check
    int got_max_delay = 0, got_max_delay_2 = 0; // For exclusivity check
    int opt;
    double interval;
    while ((opt = getopt(argc, argv, "c:dg:hi:I:jn:N:o:Pqr:s:t:u:Vw:W:x:X:")) != -1) {
        switch (opt) {
            case 'c':
                count = atoi(optarg);
                break;
            case 'd':
                sock_debug = 1;
                break;
            case 'g':
                group_size = atoi(optarg);
                break;
            case 'h':
                printf("%s", help_string);
                exit(0);
            case 'i':
                interval = atof(optarg);
                if (interval <= 0) {
                    lambda = -1;
                } else {
                    lambda = 1.0/atof(optarg);
                }
                got_interval_arg = 1;
                break;
            case 'I':
                bind_ifname = optarg;
                break;
            case 'n':
                src_port = atoi(optarg);
                break;
            case 'N':
                dst_port = atoi(optarg);
                break;
            case 'o':
                offset_seconds = atof(optarg);
                break;
            case 'P':
                do_poisson = 1;
                break;
            case 'q':
                quiet = 1;
                break;
            case 'r':
                lambda = atof(optarg);
                got_rate_arg = 1;
                break;
            case 's':
                packet_size = atoi(optarg) + 8; // 8 byte UDP header
                break;
            case 't':
                set_ttl = atoi(optarg);
                break;
            case 'u':
                uniform_range = atof(optarg);
                break;
            case 'V':
                printf("pping v%s\n", VERSION);
                exit(0);
                break;
            case 'w':
                duration = atof(optarg);
                break;
            case 'W':
                timeout = atof(optarg);
                break;
            case 'x':
                max_delay = atof(optarg);
                got_max_delay = 1;
                break;
            case 'X':
                max_delay_2 = atof(optarg);
                got_max_delay_2 = 1;
                break;
            default:
                printf("%s", help_string);
                exit(2);
        }
    }
    if (optind < argc) target_ip = argv[optind];

    // Make sure we don't have both -i and -r arguments
    if (got_interval_arg && got_rate_arg) {
        fprintf(stderr, "The -i (interval) and -r (rate) arguments are mutually exclusive.  You must use one or the other, not both.\n");
        exit(2);
    }

    // Make sure we don't have both -P and -u arguments
    if (do_poisson && (uniform_range > 0.0)) {
        fprintf(stderr, "The -P (Poisson) and -u (Uniform Range) arguments are mutually exclusive.  You must use one or the other, not both.\n");
        exit(2);
    }

    // Make sure we don't have a uniform distribution range that allows for negative delays
    if ((uniform_range > 0.0) && ((1.0/lambda - uniform_range/2.0) < 0)) {
        fprintf(stderr, "The range of uniform distribution must not allow negative delay intervals.  Set a higher target interval or a lower uniform range.\n");
        exit(2);
    }

    if ((offset_seconds >= 0) && ((uniform_range > 0.0) || do_poisson || got_interval_arg || got_rate_arg)) {
        fprintf(stderr, "The -o (offset) argument cannot be used alongside the -u (uniform), -P (Poisson), -i (interval), or -r (rate) arguments.\n");
        exit(2);
    }

    // Make sure we don't have both -x and -X arguments
    if (got_max_delay && got_max_delay_2) {
        fprintf(stderr, "The -x (max delay limit) and -X (max delay halving) arguments are mutually exclusive.  You must use one or the other, not both.\n");
        exit(2);
    }

    // Make sure the -x bound is >= 0 if set
    if (got_max_delay && max_delay < 0) {
        fprintf(stderr, "The -x (max delay limit) argument must be greater than or equal to zero.\n");
        exit(2);
    }

    // Make sure the =X bound is > 0 if set
    if (got_max_delay_2 && (max_delay_2 <= 0)) {
        fprintf(stderr, "The -X (max delay halving) argument must be greater than zero.\n");
        exit(2);
    }

    // Make sure if we have -x or -X we also have -P (no delay limits without Poisson delay)
    if ((got_max_delay || got_max_delay_2) && !do_poisson) {
        fprintf(stderr, "The -x (max delay limit) and -X (max delay halving) arguments must be used with the -P argument (Poisson delay).\n");
        exit(2);
    }

    // Make sure the destination is a valid IPv4 address
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, target_ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid target IP address: %s\n", target_ip);
        exit(2);
    }
    
    #if DRY_RUN
        // Display arguments and exit, for debugging purposes
        printf("Arguments are:\n\
            Target IP: %s\n\
            Interface: %s\n\
            Count: %d\n\
            Group Size: %u\n\
            Quiet: %u\n\
            Lambda: %f\n\
            Size: %u\n\
            Duration: %f\n\
            Timeout: %f\n\
            Max Delay (Limit): %f\n\
            Max Delay (Halving): %f\n\
            Socket Debug: %u\n\
            Set TTL: %u\n\
            Uniform Range: %f\n\
            Do Poisson: %u\n\
            Source Port: %u\n\
            Destination Port: %u\n",
            target_ip, bind_ifname, count, group_size, quiet, lambda, packet_size, duration, timeout, max_delay, max_delay_2, sock_debug, set_ttl, uniform_range, do_poisson, src_port, dst_port
        );
        exit(0);
    #endif
}

int main(int argc, char* argv[]) {
    // Initialize random number generation
    srand(time(NULL));

    // Prepare to handle interrupts
    start_interrupt_handler();

    // Parse command-line arguments (results will be stored in static variables)
    parse_args(argc, argv);

    // Create a socket
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    if (sock < 0) {
        fprintf(stderr, "Failed to create socket, do you have root privileges?\n");
		exit(2);
    }

    // Set socket debug option
    set_socket_debug(sock, sock_debug);

    // Set socket timeout option
    set_socket_timeout(sock, timeout);

    if (bind_ifname != NULL) {
        if (set_socket_bind_ifname(sock, bind_ifname) < 0) {
            fprintf(stderr, "Failed to bind to device with name '%s'.  Make sure the interface exists and you have root privileges.\n", bind_ifname);
            close(sock);
            exit(2);
        }
    }

    if (set_ttl > 0) {
        if (set_socket_ttl(sock, set_ttl) < 0) {
            fprintf(stderr, "Failed to set socket TTL=%u.\n", set_ttl);
            close(sock);
            exit(2);
        }
    }

    // Create UDP packet
    char packet[packet_size];
    memset(packet, 0, packet_size);
    struct udphdr* udph = (struct udphdr*)packet;
    udph->source = htons(src_port);
    udph->dest = htons(dst_port);
    udph->len=htons(packet_size);
    udph->check=0;

    current_time(&start_ts);
    if (offset_seconds >= 0.0) {
        struct timespec offset_ts;
        offset_delay(&offset_ts, offset_seconds);
        nanosleep(&offset_ts, NULL);
    }

    double elapsed = 0.0;
    int seq = 1;
    // Start sending packets.  Continue until count/duration is exceeded or Ctrl-C is pressed
    while ((elapsed < duration || duration < 0) && (seq <= count || count < 0) && !atomic_load(&stop_sender)) {
        for (int i=0; i<group_size; i++) {
            // Update sequence number and recompute checksum
            udph->check = 0;
            udph->check = checksum((unsigned short*)packet, sizeof(packet));

            // Compute timestamp relative to start time and store it for later
            struct timespec now;
            current_time(&now);
            elapsed = time_diff(start_ts, now);

            // Send packet
            ssize_t sent = sendto(sock, packet, sizeof(packet), 0,
                                    (struct sockaddr*)&addr, sizeof(addr));
            if (sent < 0) perror("sendto");
            else atomic_fetch_add(&sent_count, 1);
            
            if (!quiet)
                printf("Primer sent %u bytes to %s\n", packet_size+20, target_ip);

            // Wait for some amount of time determined by Poisson distribution
            seq += 1;
            if (seq > count && count >= 0) {
                break;
            }
        }
        if ((seq <= count || count < 0) && !atomic_load(&stop_sender)) {
            struct timespec delay_ts;
            if (offset_seconds >= 0.0) {
                offset_delay(&delay_ts, offset_seconds);
                nanosleep(&delay_ts, NULL);
            } else if (lambda > 0) {
                if (do_poisson) {
                    poisson_delay(&delay_ts, lambda);
                } else if (uniform_range > 0.0) {
                    uniform_delay(&delay_ts, lambda, uniform_range);
                } else {
                    fixed_delay(&delay_ts, lambda);
                }
                nanosleep(&delay_ts, NULL);
            } else {
                zero_delay(&delay_ts);
            }
        }
    }

    // Close the socket and exit
    close(sock);
    return 0;
}
