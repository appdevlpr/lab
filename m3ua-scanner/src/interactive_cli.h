#ifndef INTERACTIVE_CLI_H
#define INTERACTIVE_CLI_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include "m3ua_discovery.h"

// Error codes
#define CLI_SUCCESS 0
#define CLI_ERROR_INVALID_INPUT -1
#define CLI_ERROR_NO_NODES -2
#define CLI_ERROR_CONNECTION_FAILED -3
#define CLI_ERROR_TIMEOUT -4
#define CLI_ERROR_USER_ABORT -5

// Connection states
typedef enum {
    CONN_STATE_DISCONNECTED,
    CONN_STATE_CONNECTING,
    CONN_STATE_CONNECTED,
    CONN_STATE_TESTING,
    CONN_STATE_ERROR
} connection_state_t;

// Test results structure
typedef struct {
    char test_name[64];
    int success;
    char details[256];
    double response_time;
} test_result_t;

// Enhanced CLI context
typedef struct {
    struct m3ua_scanner_ctx *scanner_ctx;
    connection_state_t conn_state;
    char current_target[256];
    uint16_t current_port;
    test_result_t *test_results;
    size_t test_count;
    int max_retries;
    int connection_timeout;
} interactive_cli_ctx_t;

// Core interactive functions
int interactive_main_menu(interactive_cli_ctx_t *ctx);
int interactive_node_decision_prompt(const char *ip, uint16_t port, 
                                   enum osmo_ss7_asp_state state, 
                                   void *user_data);
int interactive_list_and_choose_node(interactive_cli_ctx_t *ctx);

// Enhanced connection management
int interactive_connect_to_node(interactive_cli_ctx_t *ctx, const char *ip, uint16_t port);
int interactive_disconnect_from_node(interactive_cli_ctx_t *ctx);
int interactive_reconnect_to_node(interactive_cli_ctx_t *ctx);

// Real SS7 testing functions
int interactive_run_security_tests(interactive_cli_ctx_t *ctx);
int interactive_test_sms_interception(interactive_cli_ctx_t *ctx);
int interactive_test_location_tracking(interactive_cli_ctx_t *ctx);
int interactive_test_call_forwarding(interactive_cli_ctx_t *ctx);
int interactive_test_subscriber_info(interactive_cli_ctx_t *ctx);

// Error handling and fallbacks
void interactive_handle_connection_error(interactive_cli_ctx_t *ctx, int error_code);
int interactive_retry_connection(interactive_cli_ctx_t *ctx);
void interactive_show_error_recovery_options(interactive_cli_ctx_t *ctx);

// Utility functions
void interactive_clear_input_buffer(void);
int interactive_get_integer_input(const char *prompt, int min, int max, int default_val);
char* interactive_get_string_input(const char *prompt, char *buffer, size_t size);
void interactive_display_connection_status(interactive_cli_ctx_t *ctx);
void interactive_display_test_results(interactive_cli_ctx_t *ctx);

// Context management
interactive_cli_ctx_t* interactive_cli_create(struct m3ua_scanner_ctx *scanner_ctx);
void interactive_cli_destroy(interactive_cli_ctx_t *ctx);

#endif // INTERACTIVE_CLI_H
