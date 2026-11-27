# Keep JNI classes, inner callback interfaces, and methods invoked from native code
-keep class com.hasdev.fortiipsec.vpn.NativeVpnEngine { *; }
-keep class com.hasdev.fortiipsec.vpn.NativeVpnEngine$* { *; }
-keep interface com.hasdev.fortiipsec.vpn.NativeVpnEngine$* { *; }
-keep class com.hasdev.fortiipsec.vpn.FortiIpsecVpnService { *; }
-keep class com.hasdev.fortiipsec.vpn.FortiIpsecVpnService$* { *; }
