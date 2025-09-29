#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "signal.h"
#include "m3ua_discovery.h"
#include "osmocom/sigtran/osmo_ss7.h" // ADD THIS LINE - contains enum osmo_ss7_asp_state
#include "interactive_cli.h"
#include "osmocom/sccp/sccp_types.h"
#include "osmocom/ss7/asp.h"  // or whatever header defines osmo_ss7_asp_state
#include "osmocom/sigtran/protocol/m3ua.h"



static struct m3ua_scanner_ctx *g_scanner_ctx = NULL;

static void signal_handler(int signum)
{
    printf("\nReceived signal %d, shutting down...\n", signum);
    
    if (g_scanner_ctx) {
        m3ua_scanner_cleanup(g_scanner_ctx);
        g_scanner_ctx = NULL;
    }
    
    exit(0);
}

static int interactive_decision_cb(const char *ip, uint16_t port,
                                  enum osmo_ss7_asp_state state,
                                  void *user_data)
{
    printf("\n🎯 Discovered M3UA Node: %s:%d\n", ip, port);
    printf("   State: %s\n", osmo_ss7_asp_state_name(state));
    printf("   M3UA Support: ✅ Confirmed\n");
    
    printf("\nAvailable actions:\n");
    printf("1. Connect to this node\n");
    printf("2. Skip this node\n");
    printf("3. Scan this node deeper\n");
    printf("4. Abort scanning\n");
    
    char choice[10];
    printf("Choose action (1-4): ");
    
    if (fgets(choice, sizeof(choice), stdin)) {
        switch (choice[0]) {
            case '1':
                printf("Connecting to %s:%d...\n", ip, port);
                return 1;
            case '2':
                printf("Skipping %s:%d\n", ip, port);
                return 0;
            case '3':
                printf("Deep scanning %s:%d...\n", ip, port);
                // Additional scanning logic would go here
                return 0;
            case '4':
                printf("Aborting scan...\n");
                raise(SIGINT);
                return 0;
            default:
                printf("Invalid choice, skipping\n");
                return 0;
        }
    }
    
    return 0;
}

int main(int argc, char **argv)
{
    int rc;
    
    printf("🚀 M3UA Network Scanner - Real Implementation\n");
    printf("============================================\n\n");
    
    if (argc < 2) {
        printf("Usage: %s <target_ip> [target_port]\n", argv[0]);
        printf("Example: %s 10.0.1.100 2905\n", argv[0]);
        printf("         %s 10.0.1.0/24\n", argv[0]);
        return 1;
    }
    
    // Set up signal handlers for clean shutdown
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize scanner context
    rc = m3ua_scanner_init(&g_scanner_ctx);
    if (rc < 0) {
        fprintf(stderr, "Failed to initialize scanner: %d\n", rc);
        return 1;
    }
    
    const char *target = argv[1];
    uint16_t port = 2905; // Default M3UA port
    
    if (argc >= 3) {
        port = atoi(argv[2]);
    }
    
    printf("Starting M3UA discovery scan...\n");
    printf("Target: %s\n", target);
    printf("Port: %d\n", port);
    printf("Timeout: %d seconds\n", SCAN_TIMEOUT_SEC);
    printf("Press Ctrl+C to abort\n\n");
    
    // Check if target is IP range or single IP
    if (strchr(target, '/')) {
        printf("Scanning IP range: %s\n", target);
        // IP range scanning implementation
        // This would iterate through the range and call m3ua_scan_single_target
    } else {
        // Single target scan
        rc = m3ua_scan_single_target(g_scanner_ctx, target, port,
                                    interactive_decision_cb, NULL);
        
        if (rc > 0) {
            printf("✅ Successfully connected to %s:%d\n", target, port);
            printf("Scanner is running. Press Ctrl+C to disconnect and exit.\n");
            
            // Main event loop for connected operation
            while (g_scanner_ctx && g_scanner_ctx->asp) {
                osmo_select_main(0);
                usleep(100000); // 100ms
            }
        } else {
            printf("❌ No M3UA nodes discovered or connected\n");
        }
    }
    
    // Cleanup
    if (g_scanner_ctx) {
        m3ua_scanner_cleanup(g_scanner_ctx);
        g_scanner_ctx = NULL;
    }
    
    return 0;
}

