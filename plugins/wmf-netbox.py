"""Netbox gathering functions tailored to the WMF needs."""

import logging

from re import subn

from collections import defaultdict
from typing import DefaultDict, Dict, Optional

from ipaddress import ip_address, ip_interface, ip_network

from homer.netbox import BaseNetboxDeviceData, gql_execute
from homer.config import HierarchicalConfig

logger = logging.getLogger(__name__)

HOSTNAMES_TO_GROUPS: Dict[str, Dict] = {'aux-k8s-ctrl': {'group': 'k8s_aux'},
                                        'aux-k8s-worker': {'group': 'k8s_aux'},
                                        'centrallog': {'group': 'anycast', 'ipv4_only': True},
                                        'cephosd': {'group': 'anycast'},
                                        'dns': {'group': 'anycast'},
                                        'doh': {'group': 'anycast'},
                                        'dse-k8s-worker': {'group': 'k8s_dse'},
                                        'dse-k8s-wdqs': {'group': 'k8s_dse'},
                                        'dse-k8s-wdqs-test': {'group': 'k8s_dse'},
                                        'dse-k8s-ctrl': {'group': 'k8s_dse'},
                                        'durum': {'group': 'anycast'},
                                        'ganeti': {'group': 'ganeti'},
                                        'hcaptcha-proxy': {'group': 'anycast', 'ipv4_only': True},
                                        'kubemaster': {'group': 'k8s'},
                                        'kubernetes': {'group': 'k8s'},
                                        'kubestage': {'group': 'k8s_stage'},
                                        'kubestagemaster': {'group': 'k8s_stage'},
                                        'lvs': {'group': 'pybal', 'ipv4_only': True},
                                        'ml-serve': {'group': 'k8s_mlserve'},
                                        'ml-serve-ctrl': {'group': 'k8s_mlserve'},
                                        'ml-staging-ctrl': {'group': 'k8s_mlstaging'},
                                        'ml-staging': {'group': 'k8s_mlstaging'},
                                        'mw': {'group': 'k8s'},
                                        'parse': {'group': 'k8s'},
                                        'wikikube-ctrl': {'group': 'k8s'},
                                        'wikikube-worker': {'group': 'k8s'},
                                        'wikikube-worker-exp': {'group': 'k8s'}
                                        }

SWITCHES_ROLES = ('asw', 'cloudsw')
L3_TOP_OF_RACK_MODELS = ('qfx5120-48y-afi', 'qfx5120-48y-afi2', '7220-ixr-d2l')
JUNIPER_LEGACY_SW = ('qfx5100-48s-6q', 'ex4600-40f', 'ex4300-48t')
NO_QOS_INTS = ('irb', 'lo', 'fxp', 'em', 'vme')
LOOPBACK_INT_NAMES = ('lo0', 'system0')
LARGE_ML_SERVER_TYPES = ('as-8125gs-tnmr2')


class NetboxDeviceDataPlugin(BaseNetboxDeviceData):
    """WMF specific class to gather device-specific data dynamically from Netbox."""

    def __init__(self, netbox_api, base_paths, device):
        """Initialize the instance."""
        super().__init__(netbox_api, base_paths, device)
        self._device_ip_addresses = None
        self._interface_ip_addresses = None
        self._bgp_servers = []
        self._junos_interfaces = {}
        self._qos_interfaces = {}
        self._rpm_probes = {}
        self._ibgp_config = {}
        # Init at None, and set to a dict after the first Netbox query
        # don't init at "empty dict" to diferentiate the first run from a "no bgp config on that host"
        self._bgp_config = None
        self.device_id = self._device.metadata['netbox_object'].id
        self.role = self._device.metadata['netbox_object'].role
        self.hostname = self._device.metadata['netbox_object'].name
        self.device_type = self._device.metadata['netbox_object'].device_type
        self.device_rack = self._device.metadata['netbox_object'].rack
        self.device_site = self._device.metadata['netbox_object'].site
        self.virtual_chassis = self._device.metadata['netbox_object'].virtual_chassis
        # TODO: should we instead pass the device_data object from the main Homer class to the plugin?
        self.device_data = HierarchicalConfig(base_paths['public']).get(device)

    def fetch_bgp_servers_l2(self, site: str = '') -> list:
        """Fetch VMs or servers on legacy vlans with BGP custom field set that should peer with CRs."""
        if self._bgp_servers:
            return self._bgp_servers

        # We decide if devices should peer with CR based on Vlan membership, we compile
        # in advance the legacy vlans at the site and a list of associated prefixes
        site_vlans = self._api.ipam.vlans.filter(site=site, name__isw=('private1', 'public1'))
        legacy_vlan_ids = [vlan.id for vlan in site_vlans if self.legacy_vlan_name(vlan.name)]
        if not legacy_vlan_ids:
            # Sites with only L3 switches and per-rack vlans
            return self._bgp_servers
        legacy_prefixes_nb = self._api.ipam.prefixes.filter(vlan_id=legacy_vlan_ids)
        legacy_prefixes = [ip_network(legacy_prefix) for legacy_prefix in legacy_prefixes_nb]

        # Build list of active VMs and Hosts at this site with bgp flag enabled
        filters = {'site': site, 'status': 'active', 'role': 'server', 'cf_bgp': True, 'has_primary_ip': True}
        bgp_devices = (list(self._api.dcim.devices.filter(**filters))
                       + list(self._api.virtualization.virtual_machines.filter(**filters)))

        # If they are in a legacy vlan add to the list
        for bgp_device in bgp_devices:
            device_ip = ip_interface(bgp_device.primary_ip)
            for prefix in legacy_prefixes:
                if prefix.version == device_ip.version and prefix.supernet_of(device_ip.network):  # type: ignore
                    self._bgp_servers.append(bgp_device)
                    break

        return self._bgp_servers

    def normalize_bgp_neighbor(self, server) -> dict:
        """Abstraction function to normalize the output of VM and physical servers."""
        bgp_neighbor = {}
        if server.status.value != 'active':
            return {}
        if not server.custom_fields["bgp"]:
            return {}
        server_prefix, sub_count = subn(r'\d{4}', '', server.name)
        if not sub_count:
            logger.error(f"Can't extract the server prefix from {server.name}.")
            return {}
        try:
            bgp_group = HOSTNAMES_TO_GROUPS[server_prefix]['group']
        except KeyError:
            logger.error(f"No BGP group found for {server.name}.")
            return {}
        if 'ipv4_only' in HOSTNAMES_TO_GROUPS[server_prefix]:
            ipv4_only = HOSTNAMES_TO_GROUPS[server_prefix]['ipv4_only']
        else:
            ipv4_only = False
        if server.primary_ip4:
            bgp_neighbor[4] = ip_interface(server.primary_ip4).ip
        if server.primary_ip6 and not ipv4_only:
            bgp_neighbor[6] = ip_interface(server.primary_ip6).ip
        return {'group': bgp_group, 'name': server.name, 'ip_addresses': bgp_neighbor}

    def legacy_vlan_name(self, vlan_name) -> bool:
        """Returns true if vlan name convention is legacy row-wide."""
        split_name = vlan_name.split('-')
        # If no rack location in vlan name or rack location is only 1 char (i.e. row-wide)
        if len(split_name) < 3 or len(split_name[1]) == 1:
            return True
        return False

    @staticmethod
    def _factor_bgp_group_options(group: dict) -> None:
        """Deduplicate the inheritable options between a BGP group and its sessions, in place.

        For each option, a session's value is its own if set, otherwise the group's.
        - If all the sessions share the same value, it is set on the group.
        - Sessions whose value is the same as the group's don't set the option.

        Example: if all sessions have gshut, the group gets gshut and no session has it.
        If the group has export policy 'A' and a session also has 'A', the session doesn't set it.
        """
        # Options that a session can inherit from its group, or override.
        inheritable_options = ('import_policy', 'export_policy', 'shutdown', 'gshut', 'bfd')
        for option in inheritable_options:
            # The "not set" value for this option's type: '' for str, False for bool.
            unset = type(group[option])()
            # Each session's effective value: its own if set, else the group's. The set drops duplicates.
            effective_values = {session[option] or group[option] for session in group['sessions']}
            # If all sessions end up with the same value...
            if len(effective_values) == 1:
                # ...move that value up to the group.
                group[option] = effective_values.pop()
            for session in group['sessions']:
                # If the session's effective value is what the group already provides...
                if (session[option] or group[option]) == group[option]:
                    # ...clear it on the session, since it would be redundant.
                    session[option] = unset

    def _get_circuits_by_ip_id(self, ip_id: int) -> Optional[list]:
        """Return the circuit(s) the device's interface holding the given Netbox IP is connected to.

        The interface is found from the cached GraphQL interfaces data, then run through _get_link_data(),
        which follows the cable (directly or through a patch panel) to a circuit termination.
        Sub-interfaces are handled by _get_link_data(), which looks at their parent's cable.
        LAGs are handled here: a LAG has no cable, its members do, so each member is looked up instead.
        A LAG can bundle several circuits, hence a list.

        Arguments:
            ip_id (int): the Netbox ID of the IP, e.g. a BGP session's local IP.

        Returns:
            list: pynetbox circuit records, sorted by Netbox ID, empty if the IP's interface has no circuit
                  (e.g. a loopback, or a link to another of our devices).
            None: if the IP isn't assigned to any of the device's interfaces, to let the caller log it.

        """
        interfaces = self.fetch_device_interfaces()

        # Find the interface holding the IP.
        # GraphQL returns IDs as strings, the REST API (pynetbox) as int.
        nb_int = None
        for interface in interfaces:
            for ip in interface['ip_addresses']:
                if int(ip['id']) == ip_id:
                    nb_int = interface
                    break
            if nb_int is not None:
                break
        # If the session's IP is not used on the device there is something wrong,
        # Return none to log better outside the function.
        if nb_int is None:
            return None

        # A LAG has no cable, its members do. The possible LAG is the interface's parent if it's a
        # sub-interface (e.g. ae0.101 -> ae0), or the interface itself (e.g. ae0).
        base_name = nb_int['parent']['name'] if nb_int['parent'] else nb_int['name']
        circuit_interfaces = [interface for interface in interfaces
                              if interface['lag'] and interface['lag']['name'] == base_name]
        if not circuit_interfaces:
            # Not a LAG: use the interface itself, _get_link_data() looks at its parent's cable if needed
            circuit_interfaces = [nb_int]

        # Netbox IDs of the circuits connected to those interfaces.
        # A set to de-duplicate, minus None for the interfaces not connected to a circuit.
        circuit_ids = {self._get_link_data(interface)['circuit_nb_id'] for interface in circuit_interfaces} - {None}
        if not circuit_ids:
            # No circuit. Return early, also because filtering on id=[] would return all the circuits.
            return []

        # TODO Netbox limitation; look at getting the circuit's custom field after upgrading Netbox.
        # The GraphQL interfaces query doesn't include the circuits' custom fields (e.g. state, ddos_protected),
        # so get the full circuit objects from the REST API, all in one call.
        # list() as the result is cached and iterated several times, while pynetbox returns a one-shot iterator.
        return list(self._api.circuits.circuits.filter(id=list(circuit_ids)))

    def _get_bgp_config(self) -> dict[str, dict]:
        """Return the BGP groups and sessions configured on this device in the netbox-bgp plugin.

        Returns:
            dict: peer group sorted by group name, each with its sessions sorted by peer IP.
                  (like how it's sorted on Junos)

        """
        if self._bgp_config is not None:
            return self._bgp_config

        # TODO maybe later on, migrate to GraphQL
        # Query active and offline (shutdown), ignore planned and failed sessions.
        # filtering by status=['active', 'offline'] doens't work, so work around it by merging both queries
        nb_sessions = (
            list(self._api.plugins.bgp.bgpsession.filter(device_id=self.device_id, status='active'))
            + list(self._api.plugins.bgp.bgpsession.filter(device_id=self.device_id, status='offline'))
        )
        if not nb_sessions:
            self._bgp_config = {}
            return self._bgp_config

        bgp_groups: dict[str, dict] = {}
        for nb_group in self._api.plugins.bgp.bgppeergroup.all():
            # TODO later on, maybe raise an error if there is more than 1 import/export policy
            # But for now we will enfore it with a netbox validator
            bgp_groups[nb_group.name] = {
                'import_policy': nb_group.import_policies[0].name if nb_group.import_policies else '',
                'export_policy': nb_group.export_policies[0].name if nb_group.export_policies else '',
                # Groups have no status and custom fields don't apply to whole groups (across all sites),
                # so those attributes only change if all the sessions' attribute change
                # to keep it human friendly in the router's config
                'shutdown': False,
                'gshut': False,
                'dont_export': False,
                'bfd': False,
                'sessions': [],
            }

        # Circuits of the sessions' local IPs, cached as sessions often share a local IP, e.g. on IXPs
        circuits_by_ip_id: dict[int, Optional[list]] = {}
        for session in nb_sessions:
            if not session.peer_group:
                logger.error("%s: BGP session to %s has no peer group, skipping.",
                             self.hostname, session.remote_address)
                continue

            peer_ip = ip_interface(session.remote_address.address).ip
            local_ip = ip_interface(session.local_address.address).ip

            # Netbox returns None instead of [] if no bgp_state modifier is set.
            states = set(session.custom_fields.get('bgp_state') or [])

            local_ip_id = session.local_address.id
            if local_ip_id not in circuits_by_ip_id:
                circuits_by_ip_id[local_ip_id] = self._get_circuits_by_ip_id(local_ip_id)
            circuits = circuits_by_ip_id[local_ip_id]
            if circuits is None:
                logger.warning("%s: local IP %s of the BGP session to %s is not assigned to any of the device's "
                               "interfaces.", self.hostname, local_ip, peer_ip)
                circuits = []

            # Don't export prefixes on sessions going over a circuit set to dont_export.
            # A LAG can bundle several circuits: only if all of them are set to it.
            # Store a set of true/false if the state custom field is set to dont_export
            circuits_dont_export = {circuit.custom_fields.get('state') == 'dont_export' for circuit in circuits}
            # If they're all true (all lag members, or single circuit)
            if circuits_dont_export == {True}:
                # Inject dont_export to the BGP session states
                states.add('dont_export')
            # If all the LAG members have different states, then don't inject dont_export, but log the issue.
            elif len(circuits_dont_export) > 1:
                logger.warning("%s: BGP session to %s goes over circuits not all set to dont_export (%s), "
                               "ignoring their state.", self.hostname, peer_ip,
                               ', '.join(circuit.cid for circuit in circuits))

            export_policy = session.export_policies[0].name if session.export_policies else ''
            if 'dont_export' in states:
                if 'prepend_out' in states:
                    logger.warning("%s: BGP session to %s has both dont_export and prepend_out, "
                                   "dont_export takes priority.", self.hostname, peer_ip)
                export_policy = 'BGP_reject'
            elif 'prepend_out' in states:
                # Prepend our AS by swapping the BGP_accept policy with BGP_wmf_prepend
                terms = (export_policy or bgp_groups[session.peer_group.name]['export_policy']).split()
                if 'BGP_accept' in terms:
                    export_policy = ' '.join('BGP_wmf_prepend' if term == 'BGP_accept' else term
                                             for term in terms)
                else:
                    logger.warning("%s: BGP session to %s has prepend_out but its export policy (%s) has no "
                                   "BGP_accept term, not prepending.", self.hostname, peer_ip,
                                   ' '.join(terms) or 'none')

            bgp_groups[session.peer_group.name]['sessions'].append({
                'import_policy': session.import_policies[0].name if session.import_policies else '',
                'export_policy': export_policy,
                'shutdown': session.status.value == 'offline',
                'gshut': 'gshut' in states,
                'peer_as': session.remote_as.asn,
                'local_as': session.local_as.asn,
                'peer_ip': peer_ip,
                'local_ip': local_ip,
                # The cookbook stores the device's neighbor description in the session name
                # try description the name, then set to empty string
                # Netbox validator should prevent from having no description
                'description': session.description or session.name or '',
                'bfd': bool(session.custom_fields.get('bfd')),  # bool() in case its None in Netbox
                '_sort_key': (peer_ip.version, int(peer_ip)),
            })

        bgp_config: dict[str, dict] = {}
        for group_name, group in sorted(bgp_groups.items()):
            if not group['sessions']:
                continue
            group['sessions'].sort(key=lambda session: session['_sort_key'])
            for session in group['sessions']:
                del session['_sort_key']
            self._factor_bgp_group_options(group)
            bgp_config[group_name] = group

        self._bgp_config = bgp_config
        return bgp_config

    def _get_bgp_servers(self) -> dict:
        """Servers that need BGP configured on that router."""
        bgp_neighbors: DefaultDict = defaultdict(dict)
        # For L3 switches iterate over the directly connected servers
        if self.role.slug in SWITCHES_ROLES and self.device_type.slug in L3_TOP_OF_RACK_MODELS:
            ganeti_clusters = set()
            for interface in self.fetch_device_interfaces():
                if not interface['connected_endpoints']:
                    continue
                if interface['connected_endpoints'][0]['__typename'] != 'InterfaceType':
                    continue
                if not interface['untagged_vlan'] or self.legacy_vlan_name(interface['untagged_vlan']['name']):
                    continue
                try:
                    # Use a Pynetbox query to not overload the GraphQL with extra connected_endpoints data
                    # (cluster ID here, then IPs, custom field, status, etc in normalize_bgp_neighbor)
                    # To be revisited later on as this is sub-optimal
                    z_device = self._api.dcim.devices.get(name=interface['connected_endpoints'][0]['device']['name'])
                    # Skip links to devices in other racks (i.e. lvs)

                    if z_device.rack.name != self.device_rack.name and \
                       z_device.device_type.slug not in LARGE_ML_SERVER_TYPES:
                        continue

                    # For Ganeti hosts we need to work out if VMs peer with the switch
                    if z_device.cluster and z_device.cluster not in ganeti_clusters:
                        ganeti_clusters.add(z_device.cluster)
                        hypervisors = self._api.dcim.devices.filter(cluster_id=z_device.cluster.id)
                        hypervisor_racks = set([hypervisor.rack for hypervisor in hypervisors])
                        if len(hypervisor_racks) == 1:
                            # Cluster is only in this rack, VMs should peer with SW not CR
                            bgp_vms = self._api.virtualization.virtual_machines.filter(
                                cluster_id=z_device.cluster.id, cf_bgp=True)
                            for bgp_vm in bgp_vms:
                                neighbor = self.normalize_bgp_neighbor(bgp_vm)
                                if neighbor:
                                    bgp_neighbors[neighbor['group']][neighbor['name']] = neighbor['ip_addresses']

                    neighbor = self.normalize_bgp_neighbor(z_device)
                    if neighbor:
                        bgp_neighbors[neighbor['group']][neighbor['name']] = neighbor['ip_addresses']
                except AttributeError:
                    continue

        elif self.role.slug in ('cr'):
            # For core routers fetch all the servers with the bgp routing custom field then filter them more
            for local_bgp_servers in self.fetch_bgp_servers_l2(self.device_site.slug):
                neighbor = self.normalize_bgp_neighbor(local_bgp_servers)
                if neighbor:
                    bgp_neighbors[neighbor['group']][neighbor['name']] = neighbor['ip_addresses']
        return bgp_neighbors

    # We have to specify in the Junos chassis stanza how many LAG interfaces we want to provision
    # This function returns how many ae interfaces are configured on the device
    def _get_lag_count(self) -> int:
        """Expose how may LAG interface we need instantiated (including disabled)."""
        return sum(1 for nb_int in self.fetch_device_interfaces() if nb_int['type'] == 'lag')

    def _get_vrfs(self) -> Optional[defaultdict[defaultdict, defaultdict]]:
        """Gets VRFs that need to be configured by iterating over device interfaces.

        Returns:
            dict: keyed by vrf name, with values of Netbox RD and list of member interfaces

        """
        vrfs: DefaultDict[DefaultDict, defaultdict] = defaultdict(lambda: defaultdict(list))
        for interface in self.fetch_device_interfaces():
            if interface['vrf']:
                vrfs[interface['vrf']['name']]['ints'].append(interface['name'])
                vrfs[interface['vrf']['name']]['id'] = interface['vrf']['rd']

        return vrfs

    def _get_ibgp_config(self) -> dict:
        """Returns required data for switch IBGP configuration if it is part of a defined cluster"""

        if self._ibgp_config:
            return self._ibgp_config

        if not (self.role.slug in SWITCHES_ROLES and 'ibgp_clusters' in self.device_data):
            return {}

        ibgp_clusters = self.device_data['ibgp_clusters']
        asn = None
        rr = False
        # Find cluster and pod we are part of:
        for as_number, cluster_data in ibgp_clusters.items():
            for pod_name, pod_data in cluster_data['pods'].items():
                if self.hostname in pod_data['rr']:
                    rr = True
                if self.hostname in pod_data['rr'] or self.hostname in pod_data['client']:
                    asn = as_number
                    pod = pod_data
                    pod_members = pod['rr'] + pod['client']

        if not asn:
            return {}

        ibgp_config = {
            'asn': asn,
            'rr': rr,
            'evpn': ibgp_clusters[asn]['evpn'],
            'peers': {},
            'source_ips': {},
            'ospf3': False if ibgp_clusters[asn]['evpn'] else True
        }

        # Get loopback IPs of local device
        interfaces = {int_data['name']: int_data for int_data in self.fetch_device_interfaces()}
        loop_int = [int_data for int_name, int_data in interfaces.items() if int_name in LOOPBACK_INT_NAMES]
        for address in loop_int[0]['ip_addresses']:
            ip_addr = ip_interface(address['address'])
            ibgp_config['source_ips'][ip_addr.version] = ip_addr.ip.compressed

        # Compile lists with members of wider cluster
        cluster_members = []
        cluster_rr = []
        for pod_name, pod_data in ibgp_clusters[asn]['pods'].items():
            cluster_members += (pod_data['rr'] + pod_data['client'])
            cluster_rr += pod_data['rr']

        # Populate list of peers
        ibgp_config['peers'] = defaultdict(dict)
        if rr:
            for peer_name in pod_members + cluster_rr:
                if peer_name == self.hostname:
                    continue
                ibgp_config['peers'][peer_name]["rr_client"] = True if peer_name in pod['client'] else False
        else:
            for peer_name in pod['rr']:
                ibgp_config['peers'][peer_name]["rr_client"] = False

        # Get the peer IPs from Netbox with GraphQL
        loopback_query = '''
            query ($peer_names: [String!], $loopback_names: [String!]) {
              device_list(filters: {name: {in_list: $peer_names}}) {
                name
                interfaces(filters: {name: {in_list: $loopback_names}}) {
                  name
                  ip_addresses {
                    address
            } } } }
        '''
        query_vars = {'peer_names': list(ibgp_config['peers'].keys()), 'loopback_names': LOOPBACK_INT_NAMES}
        peer_loopbacks = gql_execute(self._api, loopback_query, query_vars)

        # Add the peer loopback IPs to ibgp_config
        for loopback_data in peer_loopbacks['device_list']:
            peer_name = loopback_data['name']
            ibgp_config['peers'][peer_name]['addresses'] = {}
            for address in loopback_data['interfaces'][0]['ip_addresses']:
                ip_addr = ip_interface(address['address'])
                ibgp_config['peers'][peer_name]['addresses'][ip_addr.version] = ip_addr.ip.compressed

        # Populate list of intefaces to enable OSPF on
        ibgp_config['ospf_ints'] = self._get_ospf_ints(interfaces, cluster_members)
        self._ibgp_config = ibgp_config
        return ibgp_config

    def _get_ospf_ints(self, interfaces: dict, cluster_members: list) -> list:
        """Iterates over device interfaces and returns a list of those that need to be enabled for OSPF,
           based on whether the physical link is to another switch in the same cluster (as defined in sites.yaml).

           Implements logic to find the correct interfaces whether they be the physical itself, a LAG that it
           is part of, or an xlink irb or other subinterface"""

        ospf_ints = set()
        for int_name, int_data in interfaces.items():
            if int_name in LOOPBACK_INT_NAMES:
                ospf_ints.add(f"{int_name}.0")
                continue
            if int_data['connected_endpoints']:
                remote_device = int_data['connected_endpoints'][0]['device']['name']
                # We only enable OSPF on links to other cluster members:
                if remote_device not in cluster_members:
                    continue

                # If the link is part of a LAG we need to enable on the LAG not member
                link = interfaces[int_data['lag']['name']] if int_data['lag'] else int_data
                # If the link has IPs we run OSPF on it directly, subint / unit 0
                if link['ip_addresses'] and not link['vrf']:
                    ospf_ints.add(f"{link['name']}.0")
                    continue

                # If it has no IPs we need to check if there is a vlan trunked on it matching a L3 IRB or a subint
                port_vlans = interfaces[link['name']]['tagged_vlans']
                irb_ints = [f"irb.{vlan['vid']}" for vlan in port_vlans if "xlink" in vlan['name'].lower()]
                # Iterate over other device ints to find related irb's or subints
                for device_int in interfaces.values():
                    if device_int['vrf'] is not None:
                        continue
                    is_subint = device_int['parent'] and device_int['parent']['name'] == link['name']
                    if device_int['name'] in irb_ints or is_subint:
                        ospf_ints.add(device_int['name'])

        return sorted(ospf_ints)

    def _get_port_block_speeds(self) -> Optional[Dict[int, int]]:
        """Returns a dict keyed by first port ID of every block of 4 ports and speed for QFX5120-48Y.

        Returns:
            dict: dict keyed by first portd ID of every block of 4 with values representing speed
            None: the device is not a QFX5120-48Y model and we thus don't have to consider ports in groups

        """
        if not self._device.metadata['type'].startswith('qfx5120-48y'):
            return None

        port_blocks = {}
        for interface in self.fetch_device_interfaces():
            if interface['type'] == 'virtual' or interface['type'] == 'lag' or interface['mgmt_only'] \
                    or not interface['enabled']:
                continue

            port = int(interface['name'].split(':')[0].split('/')[-1])
            if port >= 48:
                continue

            block = port - (port % 4)
            if interface['type'].startswith('1000base'):
                speed = 1
            else:
                speed = int(interface['type'].split('gbase')[0])

            if block not in port_blocks:
                port_blocks[block] = speed
            elif port_blocks[block] != speed:
                # Return none if invalid combo, resulting in generated config without pic 0
                # stanza. This prevents an error in Netbox changing working config.
                logger.error("%s: Port block error: port %s inconsistent speed in block %s",
                             self.hostname, port, block)
                return None

        return port_blocks

    def interface_description(self, intconf):
        """Generates interface description based on data in the 'intconf' dict.

        Which gets created by get_link_data() based on various Netbox elements.

        Returns:
            str: interface description for network device, if the intconf data means we
                    don't need a custom description returns an empty string.

        """
        if not intconf['enabled']:
            return "DISABLED"

        if intconf['nb_int_desc']:
            # Custom description from Netbox description field
            return intconf['nb_int_desc']

        if intconf['tunnel']:
            if intconf['z_dev']:
                return f"{intconf['link_type']}: " \
                       f"{intconf['z_dev']}:{intconf['z_int']} {intconf['tunnel']['description']}"
            else:
                return intconf['tunnel']['description']
        if intconf['circuit_id']:
            # Link connects to a third party circuit
            cct_desc = f"{intconf['circuit_id']} {intconf.get('circuit_desc', '')}".strip()
            commit_rate = f" [{int(intconf['commit_rate'] / 1000000)}Gbps]" if intconf['commit_rate'] else ''
            if intconf['wmf_z_end']:
                # Typically transport circuit
                return f"{intconf['link_type']}: {intconf['z_dev']}:{intconf['z_int']} ({intconf['provider']}, " \
                    f"{cct_desc}){commit_rate}"
            # Typically transit/VPLS circuit
            return f"{intconf['link_type']}: {intconf['provider']} " \
                f"({cct_desc}){commit_rate}"

        if intconf['z_dev']:
            # Direct link between two WMF devices
            if intconf['link_type']:
                # Typically 'core' link between two network devices
                return f"{intconf['link_type']}: {intconf['z_dev']}:{intconf['z_int']}"
            return f"{intconf['z_dev']}"

        return ''

    def _get_link_data(self, nb_interface):
        """Returns a dict with additional link_data about interface based on multiple factors (remote endpoint,
           Netbox description, etc.)  Logic copied from previous get_int_description() function, but builds a
           dict of parameters instead of a single string.

        Returns:
            dict: dict with the following information relating to the interface:
                    enabled: whether interface is enabled in Netbox
                    nb_int_desc: the interface description field from Netbox (default: None)
                    circuit_id: the circuit id of the connected circuit (default: None)
                    circuit_desc: the circuit description if present (default: empty string)
                    circuit_nb_id: the Netbox ID of the connected circuit (default: None)
                    link_type: WMF link 'type' where needed, i.e. Core/Transit/Transpot (default: empty string)
                    z_dev: name of the device the interface connects to (default: empty string)
                    z_int: name of interface where the connection lands on connected device (default: empty string)
                    wmf_z_end: boolean indicating if the z_end device is a node managed by WMF (default: True)
                    tunnel: dict with detail of tunnel config params if it is a GRE int
                    commit_rate: sub-rated peak speed of connected service/circuit if lower than line rate,
                                 taken from the 'commit_rate' attribute of the cct (default: None)

        """
        link_data = {
            "enabled": True,
            "nb_int_desc": None,
            "circuit_id": None,
            "circuit_desc": '',
            "circuit_nb_id": None,
            "link_type": '',
            "z_dev": '',
            "z_int": '',
            "wmf_z_end": True,
            "tunnel": {},
            "commit_rate": None
        }

        # If the interface is disabled record that and return, other info irrelevant
        if not nb_interface['enabled']:
            link_data['enabled'] = False
            return link_data

        # If Netbox has a description record that in link_data
        if nb_interface['description']:
            link_data['nb_int_desc'] = nb_interface['description']

        if nb_interface['name'].startswith("gr-") or nb_interface['name'].startswith("st"):
            # Get tunnel termination that matches
            tunnel_termination = self._api.vpn.tunnel_terminations.get(termination_id=nb_interface['id'])
            if tunnel_termination is None:
                return link_data
            tunnel = self._api.vpn.tunnels.get(id=tunnel_termination.tunnel.id)
            link_data['tunnel']['source'] = ip_interface(tunnel_termination.outside_ip.address).ip
            link_data['tunnel']['name'] = tunnel.name
            link_data['tunnel']['description'] = tunnel.description
            if tunnel_termination.role.value == "spoke":
                # Right now spoke is only for CF so we can set type based on that
                link_data['wmf_z_end'] = False
                link_data['link_type'] = "Transit-tun"
                link_data['tunnel']['destination'] = ip_interface(
                    tunnel.group.custom_fields['hub_ip']['address']).ip
            else:
                z_end_termination = self._api.vpn.tunnel_terminations.get(tunnel_id=tunnel_termination.tunnel.id,
                                                                          id__n=tunnel_termination.id)
                link_data['tunnel']['destination'] = ip_interface(z_end_termination.outside_ip.address).ip
                link_data['z_dev'] = z_end_termination.termination.device.name
                link_data['z_int'] = z_end_termination.termination.name
                link_data['link_type'] = "Transport-tun"
                if tunnel.encapsulation.value == "ipsec-tunnel":
                    # Route-based IPsec tunnel, include additional properties
                    link_data['link_type'] = "IPsec-tun"
                    link_data['tunnel']['ipsec'] = {}
                    ipsec_profile = self._api.vpn.ipsec_profiles.get(id=tunnel.ipsec_profile.id)
                    # Phase 1 info
                    ike_policy = self._api.vpn.ike_policies.get(id=ipsec_profile.ike_policy.id)
                    ike_proposal = self._api.vpn.ike_proposals.get(ike_policy.proposals[0].id)
                    link_data['tunnel']['ipsec']['ike_proposal'] = {
                        'encryption': ike_proposal.encryption_algorithm.value,
                        'dh_group': ike_proposal.group.value
                    }
                    # Phase 2 info
                    ipsec_policy = self._api.vpn.ipsec_policies.get(id=ipsec_profile.ipsec_policy.id)
                    link_data['tunnel']['ipsec']['pfs_dh_group'] = ipsec_policy.pfs_group.value
                    ipsec_proposal = self._api.vpn.ipsec_proposals.get(ipsec_policy.proposals[0].id)
                    link_data['tunnel']['ipsec']['ipsec_proposal'] = {
                        'encryption': ipsec_proposal.encryption_algorithm.value
                    }
            return link_data

        # Set a_int to nb interface object of the near-side of the cable
        a_int = None
        if nb_interface['cable']:
            a_int = nb_interface
        else:
            # Try to find parent interface based on name
            for nb_int in self.fetch_device_interfaces():
                if '.' in nb_interface['name'] and nb_interface['name'].split('.')[0] == nb_int['name']:
                    if nb_int['cable']:  # If it's connected, we use that as a_int
                        a_int = nb_int
                    if not link_data['nb_int_desc'] and nb_int['description']:
                        # Set sub-int description to parent's netbox description if it has none of its own
                        link_data['nb_int_desc'] = nb_int['description']

        # If a_int not set, i.e. no connection, return here as rest of info based on what's connected
        if not a_int:
            return link_data

        # Safeguard for unterminated cables - T393188 - no need to block, so we act like there is no cable
        if not a_int['link_peers']:
            logger.error("%s: unterminated cable on %s, please delete the cable - T393188",
                         self.hostname, nb_interface['name'])
            return link_data

        # If interface connected to another NB device
        if a_int['connected_endpoints'] and a_int['connected_endpoints'][0]['__typename'] == "InterfaceType":
            b_int = a_int['connected_endpoints'][0]
            link_data['wmf_z_end'] = True
            link_data['z_int'] = b_int['name']
            if b_int['device']['virtual_chassis']:
                link_data['z_dev'] = b_int['device']['virtual_chassis']['domain'].split('.')[0]
            else:
                link_data['z_dev'] = b_int['device']['name']

            # Set link-type to core if it lands on a network device
            core_link_z_dev_types = ['cr', 'asw', 'mr', 'msw', 'pfw', 'cloudsw']
            if b_int['device']['role']['slug'] in core_link_z_dev_types:
                link_data['link_type'] = 'Core'

        if (not a_int['connected_endpoints']
           or a_int['connected_endpoints'][0]['__typename'] == 'ProviderNetworkType'):
            link_data['wmf_z_end'] = False

        circuit = None
        # If interface is directly connected to a circuit
        if a_int['link_peers'][0]['__typename'] == 'CircuitTerminationType':
            circuit = a_int['link_peers'][0]['circuit']
        # If it's connected to a circuit via patch panel
        elif (a_int['link_peers'][0]['__typename'] == 'FrontPortType'
              and a_int['link_peers'][0]['rear_port']['link_peers'][0]['__typename'] == 'CircuitTerminationType'):
            # NOTE: Patch panels could be daisy-chained, which GraphQL won't give us, but we don't have that now
            circuit = a_int['link_peers'][0]['rear_port']['link_peers'][0]['circuit']

        if circuit:
            link_data['link_type'] = circuit['type']['name']
            link_data['provider'] = circuit['provider']['name']
            link_data['circuit_id'] = circuit['cid']
            link_data['circuit_desc'] = circuit['description']
            link_data['commit_rate'] = circuit['commit_rate']
            link_data['circuit_nb_id'] = int(circuit['id'])

        return link_data

    def _get_qos_interfaces(self) -> dict:
        """ Populates the _qos_interfaces dict based on interfaces dict
            produced by _get_junos_interfaces()

            _qos_interfaces is a dict, keyed by interface name, as with dict elements as follows:
                  dscp_classifier: classifier for ipv4 dscp if required
                  dscp_ip6_classifier: classifier for ipv6 dscp if required
                  shape_rate: overall shaper rate if required
                  units: dict keyed by interface unit number to place above elements when they need to be added there
        """

        if self._qos_interfaces:
            return self._qos_interfaces

        if not self._junos_interfaces:
            self._get_junos_interfaces()

        DSCP_V4_CLASSIFIER = {
            'dscp_classifier': True
        }

        DSCP_DUAL_CLASSIFIER = {
            'dscp_classifier': True,
            'dscp_ip6_classifier': True
        }

        qos_ints: DefaultDict = defaultdict(dict)
        for int_name, int_conf in self._junos_interfaces.items():
            # We ignore certain interfaces
            if int_name.startswith(NO_QOS_INTS) or 'lag' in int_conf or not int_conf['enabled']:
                continue

            # Remaining will all get QoS so create element in dict for it
            qos_ints[int_name]['units'] = {}
            if "description" in int_conf:
                qos_ints[int_name]['description'] = int_conf['description']
            # If circuit has sub-rated peak rate set the shaper to 98% of max
            if "commit_rate" in int_conf and int_conf['commit_rate']:
                qos_ints[int_name]['shape_rate'] = int(int_conf['commit_rate'] * 0.98)

            if self.role.slug in SWITCHES_ROLES:
                # Standard L2 ports facing servers or CRs
                if 'vlans' in int_conf and int_conf['vlans']:
                    if self.device_type.slug in JUNIPER_LEGACY_SW:
                        qos_ints[int_name]['units'][0] = DSCP_V4_CLASSIFIER
                    else:
                        qos_ints[int_name]['units'][0] = DSCP_DUAL_CLASSIFIER

                # L3 routed interfaces or ports with routed sub-interfaces
                elif "ips" in int_conf or "sub" in int_conf:
                    qos_ints[int_name].update(DSCP_V4_CLASSIFIER)

            elif self.role.slug == "cr":
                if "sub" in int_conf:
                    units = int_conf['sub'].keys()
                else:
                    units = [0]

                if "link_type" in int_conf and int_conf['link_type'] in ('Core', 'Transport'):
                    for unit in units:
                        qos_ints[int_name]['units'][unit] = DSCP_DUAL_CLASSIFIER
                elif int_name.startswith("gr-"):
                    for unit, sub_conf in int_conf['sub'].items():
                        if sub_conf['link_type'] == "Transport-tun":
                            qos_ints[int_name]['units'][unit] = DSCP_DUAL_CLASSIFIER

        self._qos_interfaces = qos_ints
        return qos_ints

    def _get_rpm_probes(self) -> dict:
        """ Auto-generate probe config from transport circuit interface ips and circuit details.

            Returns a dict, keyed by the probe name, with values being a pair of rpm test source
            and destination IPs.  Probe names are strings based on the carrier and the circuit ID.
        """
        if self._rpm_probes:
            return self._rpm_probes
        # We only run these on MX platform and from our core sites to POPs
        if not self.device_type.slug.startswith("mx") or self.device_site.slug not in ("codfw", "eqiad", "eqdfw"):
            return {}
        if not self._junos_interfaces:
            self._get_junos_interfaces()

        rpm_probes: Dict[str, dict] = {}
        for int_conf in self._junos_interfaces.values():
            # Only configure probes for transport circuits to remote sites
            if int_conf.get("link_type", "") != "Transport" or self.device_site.slug in int_conf["z_dev"]:
                continue
            if "ips" in int_conf:
                unit_confs = [int_conf]
            elif "sub" in int_conf:
                unit_confs = list(int_conf["sub"].values())
            else:
                continue

            for unit_conf in unit_confs:
                # Avoid probing from both sides of circuits between eqiad/codfw/eqdfw
                if self.device_site.slug in ("eqdfw", "eqiad") and "codfw" in unit_conf["description"]:
                    continue
                # Extract the circuit and provider labels to use
                provider = unit_conf["provider"].replace("Hurricane Electric", "HE")
                # Take circuit IDs from description as it's best for multipoint VPLS
                carrier_info = unit_conf["description"].split("(")[1].replace("Hurricane Electric", "HE")
                circuit = "_".join(carrier_info.split()[1:]).replace("/", "_").replace(".", "_").rstrip(")")
                target_site = unit_conf["description"].split()[1].split(":")[0].split("-")[1]
                probe_name = f"{provider}_{target_site}_{circuit}"
                # The probe name in JunOS has a 32-char limit which we sometimes exceed
                if len(probe_name) > 32:
                    probe_name = probe_name.replace("IC-", "").rstrip("-").rstrip("_")[:32]
                rpm_probes[probe_name] = {}

                # Process the IPs and add entry for each address fam to probe
                for addr_fam, ip_int_dict in unit_conf["ips"].items():
                    ip_int = ip_interface(next(iter(ip_int_dict)))
                    # Far side IP is either one more or one less than ours, based on /31 or v6 conventions
                    if (addr_fam == 4 and ip_int.ip == ip_int.network.network_address
                       or addr_fam == 6 and int(ip_int.ip) % 2 == 1):
                        far_side_ip = ip_address(int(ip_int.ip) + 1)
                    else:
                        far_side_ip = ip_address(int(ip_int.ip) - 1)
                    probe_ips = {"source": ip_int.ip.compressed, "target": far_side_ip.compressed}
                    rpm_probes[probe_name][f"ip{addr_fam}"] = probe_ips

        return rpm_probes

    # If the specific (sub)interface has a non default MTU: return that
    # Else try to find the parent interface MTU
    # Else return None
    def interface_mtu(self, interface_name: str):
        """Return the MTU to use on a given interface."""
        mtu = None
        for nb_int in self.fetch_device_interfaces():
            if nb_int['name'] == interface_name and nb_int['enabled'] and nb_int['mtu']:
                # Exact match found
                return nb_int['mtu']
            if ('.' in interface_name and interface_name.split('.')[0] == nb_int['name']
               and nb_int['mtu'] and nb_int['enabled']):
                # Parent interface found and it have an MTU!
                mtu = nb_int['mtu']
        # Wait to be done iterating over all the device' interfaces
        # in case an exact match is found after the parent
        return mtu

    def _get_junos_interfaces(self):
        """Expose Netbox interfaces in a way that can be efficiently used by a junos template."""
        if self._junos_interfaces:
            return self._junos_interfaces

        jri = {}  # Junos interfaces
        lags_members = defaultdict(list)  # List all the lags to find mixed ones
        ignore_interfaces = ['fxp0-re0', 'fxp0-re1']  # Those are managed in `set groups`
        # Here, unlike for switches, we don't try to group interfaces together but set the proper attributes directly
        for nb_int in self.fetch_device_interfaces():
            # Regarless of what kind of interface it is, set attributes in a Juniper-ish tree
            interface_config = {}
            # TODO skip the ones we don't want
            interface_config['enabled'] = nb_int['enabled']
            interface_name = nb_int['name']
            if interface_name in ignore_interfaces:
                continue
            # Ignore VC links
            if interface_name.startswith('vcp'):
                continue
            interface_config.update(self._get_link_data(nb_int))

            interface_config['description'] = self.interface_description(interface_config)

            interface_config['type'] = nb_int['type']

            if nb_int['lag']:
                interface_config['lag'] = nb_int['lag']['name']
                jri[interface_name] = interface_config
                # We store the interfaces contributing to a specific LAG, because if they are of different types,
                # We will later need to apply the "link-speed mixed" config option.
                lags_members[nb_int['lag']['name']].append(interface_name)
                continue
            # For a LAG, the MTU is set on the ae (virtual) interface not the physical ones (bundle members)
            interface_config['mtu'] = self.interface_mtu(interface_name)

            if nb_int['mac_address']:  # Set the MAC if any in netbox
                interface_config['mac'] = nb_int['mac_address']

            if nb_int['vrf']:  # Set the VRF if any in netbox
                interface_config['vrf'] = nb_int['vrf']['name']

            if nb_int['mode']:  # If the interface is tagged or access
                interface_config['mode'] = nb_int['mode']
                # We keep the tagged vlan names
                interface_vlans = set()

                # Interface is set to access but doesn't have any vlan configured: set to default
                if interface_config['mode'] == 'access' and not nb_int['untagged_vlan']:
                    interface_vlans.add('default')

                # If any tagged interfaces add them to the list
                if nb_int['mode'] == 'tagged':
                    for tagged_vlan in nb_int['tagged_vlans']:
                        interface_vlans.add(tagged_vlan['name'])

                # If there is an untagged interface, add it to the list
                # Either it's a trunked interface, in that case it will be with the other vlans
                # Or it's an access interface and it will be alone
                if nb_int['untagged_vlan']:
                    interface_vlans.add(nb_int['untagged_vlan']['name'])
                    # Junos needs the native vlan ID and not the name
                    if nb_int['mode'] == 'tagged':
                        interface_config['native_vlan_id'] = nb_int['untagged_vlan']['vid']

                interface_config['vlans'] = list(interface_vlans)

            # Assign the IPs to the interface if any
            if len(nb_int['ip_addresses']) > 0:
                # assumes there is v4 for everything
                interface_config['ips'] = {4: {}, 6: {}}
                virt_ips = {}
                for ip_addr in nb_int['ip_addresses']:
                    if ip_addr['role'] == 'anycast':
                        count_ips_family = sum(1 for ip in nb_int['ip_addresses']
                                               if ip["family"]["value"] == ip_addr["family"]["value"])
                        if count_ips_family > 1:
                            # Int must also have a unique IP so we just save this as VGA VIP
                            virt_ips[ip_addr['address']] = None
                            interface_config['anycast_gw'] = 'vga'
                            continue
                        else:
                            interface_config['anycast_gw'] = 'single'
                    interface_config['ips'][ip_addr["family"]["value"]][ip_interface(ip_addr['address'])] = {}

                # Assume that interfaces with FHRP IPs will always have "real" IPs
                # TODO: perf regression as we now run a pynetbox query for each interface that have an IP
                for fhrp_assignment in self._api.ipam.fhrp_group_assignments.filter(interface_id=nb_int['id']):
                    for ip_addresses in fhrp_assignment.group.ip_addresses:
                        virt_ips[ip_addresses.address] = {
                            'group': fhrp_assignment.group.group_id,
                            'priority': fhrp_assignment.priority
                        }

                # Now assign any VRRP/Anycast IP to the real interface,
                # for that we need to find IPs belonging in the same subnet
                for family, int_ips in interface_config['ips'].items():
                    for int_ip in int_ips.keys():
                        for virt_ip, vrrp_data in virt_ips.items():
                            if ip_interface(virt_ip) in int_ip.network:
                                if vrrp_data is None:
                                    # Anycast GW Interface so no VRRP info
                                    interface_config['ips'][family][int_ip]['anycast'] = ip_interface(virt_ip).ip
                                else:
                                    interface_config['ips'][family][int_ip]['vrrp'] = {
                                        ip_interface(virt_ip).ip: vrrp_data
                                    }

            # Now that we have all the interface attributes, we add it to the jri dict,
            # either directly or as a 'sub' to the parent int
            if '.' in interface_name:
                # Sub-interface - add sub to existing parent or create it with sub
                parent, sub = interface_name.split('.', 1)
                if parent in jri:
                    if 'sub' not in jri[parent]:
                        jri[parent]['sub'] = {}
                    jri[parent]['sub'][sub] = interface_config
                else:
                    jri[parent] = {'sub': {sub: interface_config}, 'enabled': True}
            else:
                # Physical-int - merge data with existing or add as new element
                try:
                    jri[interface_name].update(interface_config)
                except KeyError:
                    jri[interface_name] = interface_config

            # TODO Remove some Juniper oddities, eg. sub interfaces for LAG members

        # Process LAGs
        for lag, members in lags_members.items():
            # If mixed-speed ints (based on int name) set mode to mixed
            if len(set([member.split('-')[0] for member in members])) > 1:
                jri[lag]['mixed'] = True
            # Copy 'link_type' parameter from member to LAG itself
            if not jri[lag]['link_type']:
                for member in members:
                    if jri[member]['link_type']:
                        jri[lag]['link_type'] = jri[member]['link_type']
                        break

        self._junos_interfaces = jri
        return jri

    def _get_device_interfaces(self) -> dict:
        """Retruns generic device interface data for use in templates or modules"""
        device_ints = {}

        for interface in self.fetch_device_interfaces():
            int_name = interface['name']
            device_ints[int_name] = interface
            # Augment with the derived link_data info
            link_data = self._get_link_data(interface)
            device_ints[int_name]['link_data'] = link_data
            device_ints[int_name]['description'] = self.interface_description(link_data)
            device_ints[int_name]['mtu'] = self.interface_mtu(int_name)

        return device_ints
