@load bro-simple-scan

redef Site::local_nets += { 10.10.0.0/16 };

redef Notice::type_suppression_intervals += {
    [Scan::Port_Scan] = 5min,
    [Scan::Address_Scan] = 5min,
    [Scan::Random_Scan] = 5min
};

event zeek_init() &priority=-10
    {
    Log::set_buf(Notice::LOG, F);
    }