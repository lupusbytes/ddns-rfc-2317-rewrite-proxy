#!/usr/bin/env python3
import asyncio
import dns.message
import dns.tsigkeyring
import dns.asyncquery
import dns.rcode
import dns.rdatatype
import dns.name
import dns.opcode
import dns.update
import dns.rrset
import logging
import textwrap
import sys
from config import Config

log = logging.getLogger("rfc2317-rewrite-proxy")
config: Config = None
keyring: dns.tsigkeyring.Key = None

# ------------------------------------------------------------
# SERVER IMPLEMENTATION
# ------------------------------------------------------------
class RFC2317RewriteProxy(asyncio.DatagramProtocol):
    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport
        log.info("UDP server listening")

    def datagram_received(self, data: bytes, addr):
        asyncio.create_task(self.handle_packet(data, addr))

    async def handle_packet(self, data: bytes, addr):
        try:
            try:
                req = dns.message.from_wire(data, keyring=keyring)
            except Exception:
                req = dns.message.from_wire(data, keyring=None)

            log.info("Received message from %s\n%s", addr, textwrap.indent(req.to_text(), "\t"))

            if req.opcode() != dns.opcode.UPDATE:
                log.warning("Received non-UPDATE opcode; returning NOTIMP")
                resp = dns.message.make_response(req)
                resp.set_rcode(dns.rcode.NOTIMP)
                self.transport.sendto(resp.to_wire(), addr)
                return

            rewritten_requests = self.rewrite_updates(req)
            responses = []
            worst_rcode = dns.rcode.NOERROR
            
            for rewritten_req in rewritten_requests:
                try:
                    response = await dns.asyncquery.udp(rewritten_req, config.upstream.ip_address, port=config.upstream.port, timeout=5)
                    responses.append(response)
                    log.info("Upstream response rcode=%s", dns.rcode.to_text(response.rcode()))
                    
                    # Track worst error code
                    if response.rcode() > worst_rcode:
                        worst_rcode = response.rcode()
                        
                except Exception as e:
                    log.error("Upstream query failed: %s", e)
                    worst_rcode = dns.rcode.SERVFAIL
                    # Continue processing other messages instead of failing immediately
            
            # Create a new response to send back to the client
            client_response = dns.message.make_response(req)
            client_response.set_rcode(worst_rcode)
            
            # Merge all successful responses (skip if we had errors)
            if worst_rcode == dns.rcode.NOERROR:
                for response in responses:
                    for section_name in ['answer', 'authority', 'additional']:
                        section = getattr(response, section_name)
                        client_section = getattr(client_response, section_name)
                        for rrset in section:
                            # Skip TSIG records from upstream
                            if rrset.rdtype != dns.rdatatype.TSIG:
                                client_section.append(rrset)
            
            # Sign the response for the client
            # make_response already handles TSIG context if req had TSIG
            self.transport.sendto(client_response.to_wire(), addr)

        except Exception as e:
            log.exception("Error processing request: %s", e)
            try:
                orig_msg = dns.message.from_wire(data, keyring=None)
                fail = dns.message.make_response(orig_msg)
                fail.set_rcode(dns.rcode.SERVFAIL)
                self.transport.sendto(fail.to_wire(), addr)
            except Exception:
                pass

    def rewrite_updates(self, msg: dns.message.Message):
        """Rewrite UPDATE message according to RFC2317 zone delegation rules"""
        #  +---------------------+
        #  |        Header       |
        #  +---------------------+
        #  |         Zone        | specifies the zone to be updated
        #  +---------------------+
        #  |     Prerequisite    | RRs or RRsets which must (not) preexist
        #  +---------------------+
        #  |        Update       | RRs or RRsets to be added or deleted
        #  +---------------------+
        #  |   Additional Data   | additional data
        #  +---------------------+

        # According to RFC 2136 (DNS UPDATE), the zone section:
        # - MUST contain exactly one RR (the zone SOA)
        # - Specifies which zone the update applies to
        original_zone_name = msg.zone[0].name  # Get the first (and only) zone

        msgs = []

        if not (zone_config := next((c for c in config.zones if str(original_zone_name) == c.zone_name), None)):
            msgs.append(msg)  # No rewrite needed, return original message
            log.info("No rewrite rules matched for zone '%s'; passing through original message", original_zone_name)
            return msgs

        def sort_rr_by_zone(rrsets: list[dns.rrset.RRset]) -> dict:
            rr_by_zones = {}
            for rrset in rrsets:
                labels = str(rrset.name).split('.')
                octet = int(labels[0])
                matched_zone = str(original_zone_name)
                for rule in zone_config.rewrite_rules:
                    if rule.host_start <= octet <= rule.host_end:
                        matched_zone = rule.delegated_zone_name
                        break

                if matched_zone not in rr_by_zones:
                    rr_by_zones[matched_zone] = []

                rr_by_zones[matched_zone].append(rrset)
                
            return rr_by_zones

        zone_updates = sort_rr_by_zone(msg.authority)
        zone_prereqs = sort_rr_by_zone(msg.answer)

        if (len(zone_updates) > 1):
            log.warning("UPDATE now spans multiple zones: %s", list(zone_updates.keys()))

        for zone_name, updates in zone_updates.items():
            new = dns.update.UpdateMessage(zone_name, keyring=keyring)

            for update in updates:
                rrset = update.copy()
                rrset.name = update.name.relativize(original_zone_name).derelativize(dns.name.from_text(zone_name))
                new.authority.append(rrset)

            for prereq in zone_prereqs.get(zone_name, []):
                rrset = prereq.copy()
                rrset.name = prereq.name.relativize(original_zone_name).derelativize(dns.name.from_text(zone_name))
                new.answer.append(rrset)

            log.info("Rewritten UPDATE:\n%s", textwrap.indent(new.to_text(), "\t"))
            msgs.append(new)

        return msgs

# ------------------------------------------------------------
# MAIN LOOP
# ------------------------------------------------------------
async def main():
    log.info("RFC2317 rewrite proxy starting on %s:%d", config.ip_address, config.port)
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(lambda: RFC2317RewriteProxy(), local_addr=(config.ip_address, config.port))
    shutdown = asyncio.Event()
    try:
        await shutdown.wait()
    finally:
        transport.close()

if __name__ == "__main__":
    # Load configuration
    config_file = sys.argv[1] if len(sys.argv) > 1 else "config.json"
    config = Config.load(config_file)
    keyring = config.create_keyring()
    
    # Configure logging
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
    
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Shutting down")
