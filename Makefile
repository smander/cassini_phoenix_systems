# annexa-node and its three packages (docs/superpowers/specs/2026-11-24-mission-control-design.md)
all:
	@$(MAKE) -s -C annexa
test: all
	@mkdir -p build/tmp                      # entry_lock.sh, scripts.sh and the Linux log use the top-level build/
	@$(MAKE) -s -C annexa test
	@sh tests/entry_lock.sh
	@sh tests/scripts.sh
	@sh tests/annexa_entry.sh
	@python3 mission-control/tests/test_bench.py
	@python3 mission-control/tests/test_cfdp_rx.py
	@python3 mission-control/tests/test_satellite_ground.py
	@python3 mission-control/tests/test_score.py
	@python3 mission-control/tests/test_passrun.py
	@sh tests/pass_local.sh
	@python3 mission-control/tests/test_web.py
	@python3 mission-control/tests/test_neuro_features.py
	@python3 mission-control/tests/test_neuro_train.py
	@python3 mission-control/tests/test_neuro_eval.py
	@python3 mission-control/tests/test_neuro.py
	@python3 mission-control/tests/test_packets.py
	@python3 prepare/tests/test_dataset.py
	@python3 prepare/tests/test_sets.py
	@python3 tests/tools/check_links.py
	@python3 tests/tools/check_paths.py
clean:
	@$(MAKE) -s -C annexa clean
	@rm -rf build/tmp
.PHONY: all test clean
