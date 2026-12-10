//! One queue pair per function of the Intel I350 copper controller.

#![no_std]
#![no_main]

mod igb;

use l4h_nicdrv as sdk;

sdk::driver!(igb::Igb, igb::MANIFEST);
