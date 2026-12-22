/*
 * Where an MCU sketch prints its report: PORT_OUT, named PORT_BOARD.
 * UNO Q: through the router, whose --serial-baudrate must match
 * BRIDGE_BAUD (run.sh reads it). Other boards: the USB serial port.
 */
#ifndef PORT_SERIAL_H__
#define PORT_SERIAL_H__

#ifdef __ZEPHYR__

#include <Arduino_RouterBridge.h>
#ifndef BRIDGE_BAUD
#define BRIDGE_BAUD   115200
#endif
#define PORT_BOARD   "UNO Q MCU"
#define PORT_OUT     Monitor

static inline void
port_serial_begin(void)
{
	Bridge.begin(BRIDGE_BAUD);
	Monitor.begin();
}

#else

#include <Arduino.h>
#define PORT_BOARD   "RP2040"
#define PORT_OUT     Serial

static inline void
port_serial_begin(void)
{
	Serial.begin(115200);
}

#endif

#endif
