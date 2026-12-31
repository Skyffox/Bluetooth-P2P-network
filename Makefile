setup:
	bash -c '\
	bash setup.sh && \
	source ./venv/bin/activate && \
	python -m pip install -r requirements.txt && \
	deactivate'

run-gui-simulation:
	bash -c '\
	source venv/bin/activate && \
	python ./src/simulator/graph_gui.py $(MON) $(ARG) && \
	deactivate'
