pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
    }

    triggers {
        pollSCM('H/5 * * * *')
    }

    stages {
        stage('Construccion') {
            steps {
                sh 'docker build -t securedev-app:${BUILD_NUMBER} .'
            }
        }

	stage('Pruebas') {
    		steps {
        	sh 'docker run --rm securedev-app:${BUILD_NUMBER} python -m unittest -v test_app'
    		}
	}

	stage('Auditoria de Dependencias') {
    		steps {
        	sh '''
            docker run --rm --user root securedev-app:${BUILD_NUMBER} \
                sh -c "pip install --no-cache-dir pip-audit && pip-audit -r requirements.txt"
        	'''
    		}
	}



        stage('Despliegue Laboratorio') {
            steps {
                sh '''
                    docker rm -f securedev-app || true

                    docker run -d \
                        --name securedev-app \
                        --network securedev-net \
                        -p 127.0.0.1:5000:5000 \
                        securedev-app:${BUILD_NUMBER}
                '''
            }
        }

        stage('Seguridad OWASP ZAP') {
            steps {
                script {
                    int resultado = sh(
                        returnStatus: true,
                        script: '''
                            docker rm -f securedev-zap || true

                            docker run \
                                --name securedev-zap \
                                --network securedev-net \
                                --volumes-from jenkins \
                                ghcr.io/zaproxy/zaproxy:stable \
                                bash -c 'mkdir -p /zap/wrk && zap-full-scan.py \
                                -t "http://securedev-app:5000/?input=SecureDev" \
                                -m 1 \
                                -r zap-report.html \
                                -J zap-report.json'
                        '''
                    )

                    sh '''
                        mkdir -p reports
                        docker cp securedev-zap:/zap/wrk/zap-report.html reports/
                        docker cp securedev-zap:/zap/wrk/zap-report.json reports/
                    '''

                    archiveArtifacts artifacts: 'reports/*', fingerprint: true

                    if (resultado == 1 || resultado == 2) {
                        unstable('OWASP ZAP encontro alertas de seguridad')
                    } else if (resultado != 0) {
                        error('Error durante el analisis OWASP ZAP')
                    }
                }
            }
        }
    }

    post {
        always {
            sh 'docker rm -f securedev-zap || true'
        }

        success {
            echo 'Pipeline ejecutado correctamente'
        }

        unstable {
            echo 'Se detectaron alertas de seguridad'
        }

        failure {
            echo 'Error durante el pipeline'
        }
    }
}
